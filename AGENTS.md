# PROJECT KNOWLEDGE BASE
**Project:** vendor_oneplus_camera-sm8850-common
**Seeded-at-ref:** camera-port/16.0
**Seeded-at-oid:** 41fd10618f0437e2e57c985b73e42daf3b2b080d
**Seeded-at-date:** 2026-08-14
**Generated-policy-sha256:** 831fceec497e89cad3d18f57f71d7d9fbc2bf2498062efbc079821f326bd17f0

## UPSTREAM DISTILLATION

### Scope and ownership

This project is the source-side SM8850 Oplus camera integration layer. It owns extraction declarations, product assembly, compatibility fixups, configuration, small source shims, overlays, and camera-specific SELinux policy. The paired proprietary repository owns generated payload; device projects select this layer but should not duplicate its common policy or extraction rules.

### Current delivery-parent map

- **CURRENT_PATH:** `Android.bp` declares the Soong namespace and source-built overlay integration.
- **CURRENT_PATH:** `camera-sm8850-common.mk` is the product-package, configuration, property, and copy-file entry point.
- **CURRENT_PATH:** `proprietary-files.txt` is the payload declaration consumed by extraction tooling.
- **CURRENT_PATH:** `extract-files.py`, `apk_fixups_camera_op15.py`, and `aps_heif_fixup.py` implement regeneration and targeted package repair.
- **CURRENT_PATH:** `configs/` contains init, permission, sysconfig, compatibility, and feature configuration shipped by the product makefile.
- **CURRENT_PATH:** `definer/`, `libalogencrypt/`, `overlay/`, and `safebox/` are focused source-built modules with local `Android.bp` entry points.
- **CURRENT_PATH:** `sepolicy/` owns private, public, and vendor policy for camera applications, services, properties, and files.
- **CURRENT_PATH:** `tests/test_aps_heif_fixup.py` exercises the HEIF package-fixup contract.

### Interfaces and extension boundaries

The tree integrates proprietary camera and Oplus framework surfaces; it does not make those opaque interfaces a new public Android API. Keep compatibility code narrow and consumer-driven. New open functionality should use an AOSP or Lineage/crDroid owner and leave this project as camera-specific ingress, configuration, or backend packaging.

### Build and policy rules

Keep generated payload declarations synchronized with the paired proprietary tree. A service change is incomplete unless package selection, init or VINTF declaration, service context, domain policy, and payload placement agree. Extend the existing partition-specific policy instead of broadening platform domains or copying rules into a device tree.

### Conventions and verification

History uses concise camera- or repository-scoped imperative subjects. Preserve local Python style and SPDX headers. Test extraction and fixup changes against regenerated output, then verify declaration-to-payload parity and affected Soong modules. Compilation alone does not prove app behavior, service registration, SELinux policy, or camera output.

## OUR DELTAS

None at seed. Later entries must name topic commit OIDs and must not rewrite upstream truth.
