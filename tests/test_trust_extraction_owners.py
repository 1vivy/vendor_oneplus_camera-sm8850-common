# SPDX-License-Identifier: Apache-2.0

import hashlib
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DECLARATIONS = ROOT / "proprietary-files.txt"

TA_SHA256 = {
    "odm/firmware/secure_ta/cryptoeng.b00": "bdb29051839430873be8e243b98a67aa8f2f91e00f83deff948d94947c2cdfc9",
    "odm/firmware/secure_ta/cryptoeng.b01": "63a9e20499c8a7c4164d577fdee78220fd76dcd1663bcf7e01fe4fa4caad4e62",
    "odm/firmware/secure_ta/cryptoeng.b02": "3e444809a0e08511cff09ddd521cc2d9fbf0c64f868ace246e820c53c975f2a6",
    "odm/firmware/secure_ta/cryptoeng.b03": "5a4536d2ffc9ac71a8853502a0bfaa47f8feb37eedd391907ad74a1674c97aba",
    "odm/firmware/secure_ta/cryptoeng.b04": "b6c189a048301a6275c61e3d59c381b0f530ef6fafdf3debee0b6e321ffa7268",
    "odm/firmware/secure_ta/cryptoeng.b05": "d22f2646381d1eab2bead3dde62ebc550616125862610e671142362468ec3dbb",
    "odm/firmware/secure_ta/cryptoeng.b06": "5a5a580535e69f1285b08e6c97d9d082c45b954a10f278ae1988c911c3dc4d88",
    "odm/firmware/secure_ta/cryptoeng.b07": "5a4536d2ffc9ac71a8853502a0bfaa47f8feb37eedd391907ad74a1674c97aba",
    "odm/firmware/secure_ta/cryptoeng.b08": "f99ba2f12fa03ae8df8a4803feb1f04dd9fe3dd770e02a96ffdd23b767b83475",
    "odm/firmware/secure_ta/cryptoeng.mdt": "e709129e72f702adf508e992f75c5c354a71f5062231104c2e65d763b14951e4",
    "odm/firmware/secure_ta/fidoctap.b00": "20a0179a6ec7e0a2712bdfcceee4e5c7c523456cc67925e3179d5e601cdd63c5",
    "odm/firmware/secure_ta/fidoctap.b01": "307c9202ffdde5b582a5a36063bbf550062d4ce9f3094fe129762bf72ce8ab3c",
    "odm/firmware/secure_ta/fidoctap.b02": "1a57322ed1b966f190cd96d8b3586d37c6ef2b487b6022470b614350217caa84",
    "odm/firmware/secure_ta/fidoctap.b03": "c14d7f6be18643ce9065ccdeca135536fc76c2ccfd27130de1da9cf191b98ed7",
    "odm/firmware/secure_ta/fidoctap.b04": "077300d4513af2b767f2bfe318b57a939ce6d2874f04301496aa3fdc223264df",
    "odm/firmware/secure_ta/fidoctap.b05": "d22476d55a074aed7815fde208ed6156dce5a1f729031c45eb23a4bef59a9146",
    "odm/firmware/secure_ta/fidoctap.b06": "1328f84a9ac3a5c9b633013ca8687defb49d1282eafeaf5aa28714f2bff7c460",
    "odm/firmware/secure_ta/fidoctap.b07": "c14d7f6be18643ce9065ccdeca135536fc76c2ccfd27130de1da9cf191b98ed7",
    "odm/firmware/secure_ta/fidoctap.b08": "764a678ed9fc36357dcb40621d3236ef6881774f92a27fba8a09a3d7d9299756",
    "odm/firmware/secure_ta/fidoctap.mdt": "311c1dbc606e8d796622d25376d2537923e66c092937ebe9b05859f4060aa4ce",
    "odm/firmware/secure_ta/fidotap.b00": "63600fe603d540a1cf46bfa5dff3a0f31be59dff0c6e98317b29afb575bc0adf",
    "odm/firmware/secure_ta/fidotap.b01": "90a91f3ba61d20a092f8a12328bf6c39a34f1738e6b6c2a4789846bcf4554220",
    "odm/firmware/secure_ta/fidotap.b02": "9865c7aa3b533737af2e527039e4b25f7fbe42cc9c703aaf1da7c7a7f7463c94",
    "odm/firmware/secure_ta/fidotap.b03": "00f5d3bffda853bc706fe62065102396e5d5a8525cc2bd246d035c5cd685f366",
    "odm/firmware/secure_ta/fidotap.b04": "4528d04f3b347d045ba264d5f13140af610cf4edfe1350a49da2aa4427285eed",
    "odm/firmware/secure_ta/fidotap.b05": "197b0239ffb1a6f8e52dc48539d4921d276decd587092851dcf637c5aceb92da",
    "odm/firmware/secure_ta/fidotap.b06": "9e8ef4e572bdee6226916eff4bbe60d50ebaadd2b5fc3fa1afa5d6903ec3f2e4",
    "odm/firmware/secure_ta/fidotap.b07": "00f5d3bffda853bc706fe62065102396e5d5a8525cc2bd246d035c5cd685f366",
    "odm/firmware/secure_ta/fidotap.b08": "89869b033ca53fac4218868cd7f3c359455076e4948ec1de2510ba0751df6fe5",
    "odm/firmware/secure_ta/fidotap.mdt": "4ace7b50da408585f74847fd40f837b2a0c54fb5ba43705c6fc641c0e0d70630",
}

COMMON_ONLY_FIDO_DESTINATIONS = {
    "system_ext/etc/permissions/vendor-oplus-hardware-biometrics-fido.xml",
    "system_ext/etc/permissions/vendor-oplus-hardware-biometrics-fido2.xml",
    "system_ext/framework/vendor.oplus.hardware.fido.fido2ca-V1-java.jar",
    "system_ext/framework/vendor.oplus.hardware.fido.fidoca-V1-java.jar",
}
DUPLICATE_ODM_FIDO_REGISTRATIONS = {
    "odm/etc/permissions/vendor-oplus-hardware-biometrics-fido.xml",
    "odm/etc/permissions/vendor-oplus-hardware-biometrics-fido2.xml",
}

RETAINED_SERVICES_AND_MANIFESTS = {
    "odm/bin/hw/vendor.oplus.hardware.cryptoeng@1.0-service",
    "odm/bin/hw/vendor.oplus.hardware.fido.fido2ca@1.0-service",
    "odm/bin/hw/vendor.oplus.hardware.fido.fidoca@1.0-service",
    "odm/etc/vintf/manifest/manifest_oplus_cryptoeng.xml",
    "odm/etc/vintf/manifest/manifest_oplus_fido.xml",
    "odm/etc/vintf/manifest/manifest_oplus_fido2.xml",
}


def declared_destinations() -> list[str]:
    destinations: list[str] = []
    for raw_line in DECLARATIONS.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        path = line.split(";", 1)[0].split("|", 1)[0]
        destinations.append(path.split(":", 1)[-1])
    return destinations


class TrustExtractionOwnersTest(unittest.TestCase):
    def test_camera_owns_each_trust_ta_destination_once(self) -> None:
        destinations = declared_destinations()
        self.assertEqual(30, len(TA_SHA256))
        for destination in TA_SHA256:
            self.assertEqual(1, destinations.count(destination), destination)

    def test_common_fido_inputs_are_not_camera_owned(self) -> None:
        destinations = set(declared_destinations())
        self.assertEqual(set(), COMMON_ONLY_FIDO_DESTINATIONS & destinations)
        self.assertEqual(set(), DUPLICATE_ODM_FIDO_REGISTRATIONS & destinations)

    def test_retains_camera_trust_services_and_manifests(self) -> None:
        destinations = declared_destinations()
        for destination in RETAINED_SERVICES_AND_MANIFESTS:
            self.assertEqual(1, destinations.count(destination), destination)

    def test_selected_ta_payload_hashes(self) -> None:
        payload_root_value = os.environ.get("I37_PAYLOAD_ROOT")
        if payload_root_value is None:
            self.skipTest("set I37_PAYLOAD_ROOT to verify extracted payload bytes")
        payload_root = Path(payload_root_value)
        for relative_path, expected_hash in TA_SHA256.items():
            payload = payload_root / relative_path
            self.assertTrue(payload.is_file(), relative_path)
            actual_hash = hashlib.sha256(payload.read_bytes()).hexdigest()
            self.assertEqual(expected_hash, actual_hash, relative_path)


if __name__ == "__main__":
    _ = unittest.main()
