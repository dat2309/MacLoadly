import asyncio
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from keychain_store import KeychainStore, SecurityError
from wifi_devices import Discovery, local_address, merge_rows


class WifiTests(unittest.TestCase):
    def setUp(self):
        self.store = KeychainStore({"version": 1, "items": {}})
        self.discovery = Discovery(self.store, Path(tempfile.gettempdir()))

    def test_only_local_unicast_addresses_are_contacted(self):
        for address in ("192.168.1.20", "10.0.0.2", "fe80::123%en0", "fd00::123"):
            self.assertTrue(local_address(address))
        for address in ("8.8.8.8", "https://example.test", "127.0.0.1", "::", "224.0.0.251", "::1"):
            self.assertFalse(local_address(address))

    def test_same_phone_deduplicates_and_prefers_usb(self):
        network = {"serial": "1234-abcd", "connection_type": "Network", "paired": True}
        usb = {"serial": "1234ABCD", "connection_type": "USB", "paired": True}
        self.assertEqual(merge_rows([network, usb]), [usb])
        self.assertEqual(merge_rows([usb, network]), [usb])

    def test_mux_network_entries_require_live_connection(self):
        offline = types.SimpleNamespace(serial="offline", connection_type="Network", devid=1)
        online = types.SimpleNamespace(serial="online", connection_type="Network", devid=2)
        usb = types.SimpleNamespace(serial="wired", connection_type="USB", devid=3)
        client = types.SimpleNamespace(udid="online", close=AsyncMock())
        with patch("pymobiledevice3.usbmux.list_devices", new=AsyncMock(return_value=[offline, online, usb])), \
             patch("pymobiledevice3.lockdown.create_using_usbmux",
                   new=AsyncMock(side_effect=[ConnectionError(), client])) as probe:
            rows = asyncio.run(self.discovery.mux_rows())
        self.assertEqual([row["serial"] for row in rows], ["online", "wired"])
        self.assertTrue(all(not call.kwargs["autopair"] for call in probe.call_args_list))
        client.close.assert_awaited_once()

    def test_native_bonjour_hints_do_not_need_python_browse(self):
        self.discovery.configure([{"port": 62078, "addresses": ["192.168.1.20", "8.8.8.8", "192.168.1.20"]},
                                  {"port": 80, "addresses": ["192.168.1.30"]}])
        with patch("pymobiledevice3.bonjour.browse_mobdev2", new_callable=AsyncMock) as browse:
            addresses = asyncio.run(self.discovery.bonjour_addresses())
        self.assertEqual(addresses, ["192.168.1.20"])
        browse.assert_not_called()

    def test_wifi_survives_empty_usbmux_and_uses_scan_cache(self):
        network = {"serial": "phone", "connection_type": "Network", "paired": True}
        with patch.object(self.discovery, "mux_rows", new=AsyncMock(return_value=[])), \
             patch.object(self.discovery, "bonjour_addresses", new=AsyncMock(return_value=["192.168.1.20"])), \
             patch.object(self.discovery, "probe", new=AsyncMock(return_value=network)) as probe, \
             patch.object(self.discovery, "pair_record", new=AsyncMock(return_value={"HostID": "fake"})):
            async def run():
                self.assertEqual(await self.discovery.scan(), [network])
                self.assertEqual(await self.discovery.scan(), [network])
            asyncio.run(run())
            self.assertEqual(probe.await_count, 1)

    def test_direct_wifi_connection_checks_pairing_and_identity(self):
        row = {"serial": "1234-abcd", "connection_type": "Network", "paired": True}
        self.discovery.endpoints["1234abcd"] = "192.168.1.20"
        client = types.SimpleNamespace(paired=True, udid="1234ABCD", close=AsyncMock())
        with patch.object(self.discovery, "scan", new=AsyncMock(return_value=[row])), \
             patch.object(self.discovery, "pair_record", new=AsyncMock(return_value={"HostID": "fake"})), \
             patch("pymobiledevice3.lockdown.create_using_tcp", new=AsyncMock(return_value=client)) as create:
            self.assertIs(asyncio.run(self.discovery.connect("1234-abcd")), client)
            self.assertFalse(create.call_args.kwargs["autopair"])
            self.assertEqual(create.call_args.args[0], "192.168.1.20")

    def test_wifi_mismatched_device_is_closed_and_rejected(self):
        self.discovery.endpoints["phone"] = "192.168.1.20"
        client = types.SimpleNamespace(paired=True, udid="different", close=AsyncMock())
        with patch.object(self.discovery, "scan", new=AsyncMock(return_value=[])), \
             patch.object(self.discovery, "pair_record", new=AsyncMock(return_value={"HostID": "fake"})), \
             patch("pymobiledevice3.lockdown.create_using_tcp", new=AsyncMock(return_value=client)):
            with self.assertRaises(SecurityError):
                asyncio.run(self.discovery.connect("phone"))
            client.close.assert_awaited_once()

    def test_no_pairing_record_never_starts_new_pairing(self):
        self.discovery.endpoints["phone"] = "192.168.1.20"
        with patch.object(self.discovery, "scan", new=AsyncMock(return_value=[])), \
             patch.object(self.discovery, "pair_record", new=AsyncMock(return_value=None)), \
             patch("pymobiledevice3.lockdown.create_using_tcp", new_callable=AsyncMock) as create:
            with self.assertRaises(SecurityError):
                asyncio.run(self.discovery.connect("phone"))
            create.assert_not_called()


if __name__ == "__main__":
    unittest.main()
