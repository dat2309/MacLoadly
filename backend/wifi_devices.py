"""USB + paired Bonjour Wi-Fi discovery, and direct Wi-Fi lockdown fallback."""
import asyncio
import ipaddress
import plistlib
import time

from keychain_store import SecurityError
from scheduler import device_key


def local_address(value):
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
        return (address.is_private or address.is_link_local) and not (address.is_loopback or address.is_multicast or address.is_unspecified)
    except (ValueError, AttributeError):
        return False


def merge_rows(rows):
    devices = {}
    for row in rows:
        if not row.get("serial"):
            continue
        key = device_key(row["serial"])
        prior = devices.get(key)
        if prior is None or (row.get("connection_type") == "USB" and prior.get("connection_type") != "USB") or (row.get("paired") and not prior.get("paired")):
            devices[key] = row
    return list(devices.values())


class Discovery:
    def __init__(self, store, root):
        self.store, self.root = store, root
        self.hints = []
        self.rows = None
        self.endpoints = {}
        self.updated = 0
        self.warning = ""
        self.core = None

    def configure(self, hints):
        self.hints = hints if isinstance(hints, list) else []

    async def pair_record(self, udid):
        item = self.store.path(f"devices/{device_key(udid)}.plist")
        if item.exists():
            return plistlib.loads(item.read_bytes())
        from pymobiledevice3.pair_records import get_itunes_pairing_record, get_local_pairing_record, get_usbmux_pairing_record
        from pymobiledevice3.common import get_home_folder
        # The system folder cannot be enumerated by ordinary users, but a known
        # UDID may still be readable. Do not let a stuck mux block that lookup.
        record = get_itunes_pairing_record(udid) or get_local_pairing_record(udid, get_home_folder())
        if record is None:
            try:
                record = await asyncio.wait_for(get_usbmux_pairing_record(udid), 3)
            except Exception:
                return None
        if record and record.get("HostID"):
            item.write_bytes(plistlib.dumps(record))
            return record
        return None

    async def mux_rows(self):
        from pymobiledevice3 import usbmux
        try:
            devices = await asyncio.wait_for(usbmux.list_devices(), 4)
        except Exception:
            self.warning = "Dịch vụ USB chưa phản hồi; vẫn đang dò iPhone qua Wi-Fi."
            return []
        async def reachable(row):
            if row.connection_type == "USB":
                return True
            if row.connection_type != "Network":
                return False
            from pymobiledevice3.lockdown import create_using_usbmux
            try:
                client = await asyncio.wait_for(
                    create_using_usbmux(serial=row.serial, connection_type="Network", autopair=False), 4)
                try:
                    return bool(client.udid and device_key(client.udid) == device_key(row.serial))
                finally:
                    await client.close()
            except Exception:
                return False

        available = await asyncio.gather(*(reachable(row) for row in devices))
        return [{"serial": row.serial, "connection_type": row.connection_type,
                 "device_id": row.devid, "name": "iPhone / iPad", "paired": True}
                for row, connected in zip(devices, available) if connected]

    async def bonjour_addresses(self):
        candidates = [address for hint in self.hints if isinstance(hint, dict) and hint.get("port") == 62078
                      for address in hint.get("addresses", []) if local_address(address)]
        if not candidates:
            from pymobiledevice3.bonjour import browse_mobdev2
            try:
                for service in await asyncio.wait_for(browse_mobdev2(timeout=3), 5):
                    if service.port == 62078:
                        candidates.extend(address.full_ip for address in service.addresses if local_address(address.full_ip))
            except Exception:
                pass
        return list(dict.fromkeys(candidates))[:12]

    async def probe(self, address):
        from pymobiledevice3.service_connection import ServiceConnection
        from pymobiledevice3.lockdown import create_using_tcp
        service = None
        client = None
        try:
            # Identity only, without attempting to create a new pairing.
            service = await asyncio.wait_for(ServiceConnection.create_using_tcp(address, 62078), 3)
            reply = await asyncio.wait_for(service.send_recv_plist({"Label": "MacLoadly", "Request": "GetValue"}), 3)
            values = reply.get("Value") or {}
            udid = values.get("UniqueDeviceID")
            if not isinstance(udid, str) or not udid:
                return None
            await service.close()
            service = None
            record = await self.pair_record(udid)
            paired = False
            if record:
                try:
                    client = await asyncio.wait_for(create_using_tcp(address, identifier=udid, pair_record=record, autopair=False), 6)
                    paired = bool(client.paired and client.udid and device_key(client.udid) == device_key(udid))
                    if paired:
                        values = client.all_values
                except Exception:
                    pass
            self.endpoints[device_key(udid)] = address
            return {"serial": udid, "connection_type": "Network", "name": values.get("DeviceName") or "iPhone / iPad",
                    "paired": paired, "device_id": None}
        except Exception:
            return None
        finally:
            if client is not None:
                await client.close()
            if service is not None:
                await service.close()

    async def scan(self):
        if self.rows is not None and time.monotonic() - self.updated < 30:
            return self.rows
        async def core_rows():
            return await asyncio.to_thread(self.core.scan) if self.core is not None else []
        async def bonjour_rows():
            addresses = await self.bonjour_addresses()
            return await asyncio.gather(*(asyncio.wait_for(self.probe(address), 14) for address in addresses),
                                        return_exceptions=True)

        mux, probes, core = await asyncio.gather(self.mux_rows(), bonjour_rows(), core_rows())
        rows = merge_rows(mux + [row for row in probes if isinstance(row, dict)] + core)
        # Cache existing USB/Finder pairing in Keychain for Wi-Fi reconnects.
        await asyncio.gather(*(self.pair_record(row["serial"]) for row in rows if row.get("paired") and row.get("source") != "CoreDevice"), return_exceptions=True)
        self.rows, self.updated = rows, time.monotonic()
        return rows

    def list_devices(self):
        return asyncio.run(self.scan())

    def prepare(self, serial):
        rows = self.list_devices()
        selected = next((row for row in rows if device_key(row["serial"]) == device_key(serial)), None)
        if selected is None:
            raise SecurityError("[E_DEVICE_OFFLINE] iPhone đã ngắt kết nối. Bật Wi-Fi hoặc cắm cáp rồi quét lại.")
        if self.core is not None and selected.get("source") == "CoreDevice":
            self.core.prepare(serial)
        return selected

    async def connect(self, serial=None, prefer_usb=True):
        from pymobiledevice3.lockdown import create_using_tcp
        rows = await self.scan()
        if serial is None:
            candidates = [row for row in rows if row.get("paired")]
            if len(candidates) != 1:
                raise SecurityError("Chọn đúng iPhone trong danh sách thiết bị trước khi tiếp tục.")
            serial = candidates[0]["serial"]
        key = device_key(serial)
        row = next((row for row in rows if device_key(row["serial"]) == key), None)
        if row is not None and row.get("connection_type") == "USB":
            try:
                return await asyncio.wait_for(self.original_create(serial, prefer_usb=prefer_usb), 8)
            except Exception:
                pass
        address = self.endpoints.get(key)
        if address:
            record = await self.pair_record(serial)
            if not record:
                raise SecurityError("Đã thấy iPhone qua Wi-Fi nhưng chưa đọc được ghép đôi. Kết nối cáp một lần, mở khóa và chọn Trust.")
            client = await asyncio.wait_for(create_using_tcp(address, identifier=serial, pair_record=record, autopair=False), 8)
            if not client.paired or not client.udid or device_key(client.udid) != key:
                await client.close()
                raise SecurityError("iPhone không xác nhận ghép đôi hoặc định danh không khớp. Đã dừng kết nối.")
            return client
        # A network device may still be available through usbmuxd directly.
        return await asyncio.wait_for(self.original_create(serial, prefer_usb=prefer_usb), 8)


def install(store, root):
    from emload import device, lockdown
    discovery = Discovery(store, root)
    discovery.original_create = lockdown.create
    device.list_devices = discovery.list_devices
    lockdown.create = discovery.connect
    from core_devices import attach
    attach(discovery)
    return discovery
