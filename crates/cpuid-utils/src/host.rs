// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[cfg(not(target_os = "linux"))]
use bhyve_api::{VmmCtlFd, VmmFd};
use propolis_types::{CpuidIdent, CpuidValues, CpuidVendor};
use thiserror::Error;

use crate::{
    bits::{
        AmdExtLeaf1DCacheType, AmdExtLeaf1DEax, Leaf1Ecx, Leaf7Sub0Ebx,
        EXTENDED_BASE_LEAF, MAX_REASONABLE_SUBLEAVES, STANDARD_BASE_LEAF,
    },
    CpuidMapInsertError, CpuidSet,
};

#[derive(Debug, Error)]
pub enum GetHostCpuidError {
    #[error("failed to insert into the CPUID map")]
    CpuidInsertFailed(#[from] CpuidMapInsertError),

    #[error("CPUID vendor not recognized: {0}")]
    VendorNotRecognized(&'static str),

    #[error("I/O error from bhyve API")]
    BhyveError(#[from] std::io::Error),
}

/// A wrapper around a handle to a bhyve VM that can be used to query bhyve's
/// default CPUID values.
#[cfg(not(target_os = "linux"))]
struct Vm {
    vm: bhyve_api::VmmFd,
    bhyve_api_version: u32,
}

#[cfg(not(target_os = "linux"))]
impl Vm {
    fn new() -> Result<Self, GetHostCpuidError> {
        let name = format!("cpuid-gen-{}", std::process::id());
        let mut req = bhyve_api::vm_create_req::new(name.as_bytes())
            .expect("valid VM name");

        let ctl = VmmCtlFd::open()?;
        let _ = unsafe { ctl.ioctl(bhyve_api::VMM_CREATE_VM, &mut req) }?;
        let bhyve_api_version = ctl.api_version()?;

        let vm = match VmmFd::open(&name) {
            Ok(vm) => vm,
            Err(e) => {
                // Attempt to manually destroy the VM if we cannot open it
                let _ = ctl.vm_destroy(name.as_bytes());
                return Err(e.into());
            }
        };

        Ok(Self { vm, bhyve_api_version })
    }

    fn api_version(&self) -> u32 {
        self.bhyve_api_version
    }

    fn allow_x2apic(&self) -> Result<(), GetHostCpuidError> {
        let mut data = bhyve_api::vm_x2apic {
            cpuid: 0,
            state: bhyve_api::x2apic_state::X2APIC_ENABLED,
        };
        unsafe { self.vm.ioctl(bhyve_api::VM_SET_X2APIC_STATE, &mut data) }?;
        Ok(())
    }

    fn query(
        &self,
        vlc_eax: u32,
        vlc_ecx: u32,
    ) -> Result<CpuidValues, GetHostCpuidError> {
        let mut data = bhyve_api::vm_legacy_cpuid {
            vlc_vcpuid: 0,
            vlc_eax,
            vlc_ecx,
            ..Default::default()
        };
        unsafe { self.vm.ioctl(bhyve_api::VM_LEGACY_CPUID, &mut data) }?;
        Ok(CpuidValues {
            eax: data.vlc_eax,
            ebx: data.vlc_ebx,
            ecx: data.vlc_ecx,
            edx: data.vlc_edx,
        })
    }
}

#[cfg(not(target_os = "linux"))]
impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.vm.ioctl_usize(bhyve_api::VM_DESTROY_SELF, 0);
    }
}

/// A lookup table populated from KVM's `KVM_GET_SUPPORTED_CPUID` ioctl.
#[cfg(target_os = "linux")]
struct KvmCpuid {
    entries: std::collections::BTreeMap<(u32, Option<u32>), CpuidValues>,
    brand_string_empty: bool,
}

#[cfg(target_os = "linux")]
impl KvmCpuid {
    fn open() -> Result<Self, GetHostCpuidError> {
        let kvm = kvm_api::KvmFd::open()?;
        let raw = kvm.get_supported_cpuid()?;
        Ok(Self::from_raw(&raw))
    }

    fn from_raw(raw: &[kvm_api::kvm_cpuid_entry2]) -> Self {
        let mut entries = std::collections::BTreeMap::new();
        for entry in raw {
            // Do not include hypervisor leaves (0x4000_0000..=0x4000_FFFF):
            // Propolis's enlightenment layer injects its own hypervisor leaves
            // and requires them not to be present in the base profile.
            if (0x4000_0000..=0x4000_FFFF).contains(&entry.function) {
                continue;
            }
            let subleaf = if entry.flags
                & kvm_api::KVM_CPUID_FLAG_SIGNIFCANT_INDEX
                != 0
            {
                Some(entry.index)
            } else {
                None
            };
            entries.insert(
                (entry.function, subleaf),
                CpuidValues {
                    eax: entry.eax,
                    ebx: entry.ebx,
                    ecx: entry.ecx,
                    edx: entry.edx,
                },
            );
        }

        let brand_string_empty = (0x8000_0002..=0x8000_0004).all(|leaf| {
            entries.get(&(leaf, None)).copied().unwrap_or_default()
                == CpuidValues::default()
        });

        Self { entries, brand_string_empty }
    }

    fn query(
        &self,
        eax: u32,
        ecx: u32,
    ) -> Result<CpuidValues, GetHostCpuidError> {
        let mut val = self
            .entries
            .get(&(eax, Some(ecx)))
            .copied()
            .or_else(|| {
                if ecx == 0 {
                    self.entries.get(&(eax, None)).copied()
                } else {
                    None
                }
            })
            .unwrap_or_default();

        match eax {
            // Leaf 1 ECX bit 31 indicates execution under a hypervisor.
            0x1 => {
                val.ecx |= Leaf1Ecx::HV_GUEST.bits();
            }
            // KVM_GET_SUPPORTED_CPUID commonly leaves the processor brand
            // string zeroed; fall back to host CPUID so SMBIOS proc_version
            // gets a meaningful processor name.
            0x8000_0002..=0x8000_0004 if self.brand_string_empty => {
                val = query(CpuidIdent::leaf(eax));
            }
            _ => {}
        }

        Ok(val)
    }
}

/// Queries the supplied CPUID leaf on the caller's machine.
#[cfg(target_arch = "x86_64")]
pub fn query(leaf: CpuidIdent) -> CpuidValues {
    core::arch::x86_64::__cpuid_count(leaf.leaf, leaf.subleaf.unwrap_or(0))
        .into()
}

#[cfg(not(target_arch = "x86_64"))]
pub fn query(_leaf: CpuidIdent) -> CpuidValues {
    panic!("host CPUID queries only work on x86-64 hosts")
}

fn collect_cpuid(
    query: &impl Fn(u32, u32) -> Result<CpuidValues, GetHostCpuidError>,
) -> Result<CpuidSet, GetHostCpuidError> {
    let mut set = CpuidSet::default();

    // Enumerate standard leaves and copy their values into the output set.
    //
    // Note that enumeration order matters here: leaf D is only treated as
    // having subleaves if leaf 1 indicates support for XSAVE.
    let std = query(STANDARD_BASE_LEAF, 0)?;
    set.vendor = CpuidVendor::try_from(std)
        .map_err(GetHostCpuidError::VendorNotRecognized)?;
    let mut xsave_supported = false;
    for leaf in 0..=std.eax {
        match leaf {
            0x1 => {
                let data = query(leaf, 0)?;
                xsave_supported = (Leaf1Ecx::from_bits_retain(data.ecx)
                    & Leaf1Ecx::XSAVE)
                    .bits()
                    != 0;
                set.insert(CpuidIdent::leaf(leaf), data)?;
            }
            // Leaf 0x4 is a series of subleaves terminated by a subleaf with
            // "type" (EAX bits 4-0) of 0. In practice there are typically four
            // subleaves but we'll gather them until there an unreasonable
            // number or we find an invalid leaf.
            0x4 => {
                for i in 0..MAX_REASONABLE_SUBLEAVES {
                    let data = query(leaf, i)?;
                    if data.eax & 0x1f == 0 {
                        break;
                    }

                    set.insert(CpuidIdent::subleaf(leaf, i), data)?;
                }
            }
            // Leaf 0x7 subleaf 0 eax indicates the total number of leaf-7
            // subleaves.
            0x7 => {
                let mut data = query(leaf, 0)?;

                // Leaf 0x7 EBX bits 12 and 15 indicate PQM and PQE support on
                // AMD CPUs, and aspects of RDT support on Intel CPUs. In both
                // cases, if the bits are set, leaves 0xF and 0x10 are actually
                // subleaves with further capability information for the
                // corresponding features. We don't support passing these
                // features along, so mask out the bits.
                data.ebx &= !(Leaf7Sub0Ebx::PQM | Leaf7Sub0Ebx::PQE).bits();

                set.insert(CpuidIdent::subleaf(leaf, 0), data)?;
                for subleaf in 1..=data.eax {
                    let sub_data = query(leaf, subleaf)?;
                    set.insert(CpuidIdent::subleaf(leaf, subleaf), sub_data)?;
                }
            }
            // Leaf 0xB contains CPU topology information. Although this leaf
            // can theoretically support many levels of information, bhyve
            // supports only subleaves 0 and 1, so just query those without
            // trying to reason about exactly how many topology nodes the host
            // exposes.
            0xB => {
                set.insert(CpuidIdent::subleaf(leaf, 0), query(leaf, 0)?)?;
                set.insert(CpuidIdent::subleaf(leaf, 1), query(leaf, 1)?)?;
            }
            // Leaf 0xD contains information about extended processor state.
            0xD if xsave_supported => {
                let data = query(leaf, 0)?;
                set.insert(CpuidIdent::subleaf(leaf, 0), data)?;

                // Subleaf 0 edx:eax contains a 64-bit mask indicating what
                // features requiring extended state can be enabled in xcr0.
                let xcr0_bits =
                    u64::from(data.eax) | (u64::from(data.edx) << 32);

                let data = query(leaf, 1)?;
                set.insert(CpuidIdent::subleaf(leaf, 1), data)?;

                // Subleaf 1 edx:ecx contains a 64-bit mask indicating what
                // features requiring extended state can be enabled in the
                // IA32_XSS MSR.
                let xss_bits =
                    u64::from(data.ecx) | (u64::from(data.edx) << 32);

                // Subleaves 2 through 63 are valid if the corresponding mask
                // bit is set either in the xcr0 mask returned by subleaf 0 or
                // the XSS mask returned by subleaf 1.
                for ecx in 2..64 {
                    if (1 << ecx) & (xcr0_bits | xss_bits) == 0 {
                        continue;
                    }

                    set.insert(
                        CpuidIdent::subleaf(leaf, ecx),
                        query(leaf, ecx)?,
                    )?;
                }
            }
            // Leaf 0xF describes Platform QoS Monitoring ("PQM").
            0xF => {
                // Since we're hiding PQM, provide an empty leaf here.
                set.insert(CpuidIdent::leaf(leaf), CpuidValues::default())?;
            }
            // Leaf 0x10 describes Platform QoS Enforcement ("PQE").
            0x10 => {
                // Since we're hiding PQE, provide an empty leaf here.
                set.insert(CpuidIdent::leaf(leaf), CpuidValues::default())?;
            }
            // Leaf 0x18 is similar to leaf 0x4: Intel-only, it is a series of
            // subleaves describing potentially-shared processor structures.
            // Unlike leaf 0x4, subleaf 0 EAX describes the maximum valid
            // subleaf, and subleaves are not guaranteed to be contiguous up to
            // that level. On real systems there are upwards of eight subleaves
            // (at least on Ice Lake).
            0x18 => {
                let top_subleaf = query(leaf, 0)?;

                let limit =
                    std::cmp::min(MAX_REASONABLE_SUBLEAVES, top_subleaf.eax);

                for i in 0..limit {
                    let data = query(leaf, i)?;
                    set.insert(CpuidIdent::subleaf(leaf, i), data)?;
                }
            }
            _ => {
                set.insert(CpuidIdent::leaf(leaf), query(leaf, 0)?)?;
            }
        }
    }

    let extended = query(EXTENDED_BASE_LEAF, 0)?;
    for leaf in EXTENDED_BASE_LEAF..=extended.eax {
        match leaf {
            0x8000_001D => {
                for subleaf in 0..=u32::MAX {
                    let data = query(leaf, subleaf)?;
                    let eax = AmdExtLeaf1DEax::from_bits_retain(data.eax);
                    if eax.cache_type() == AmdExtLeaf1DCacheType::Null {
                        break;
                    }

                    set.insert(CpuidIdent::subleaf(leaf, subleaf), data)?;
                }
            }
            // Leaf 0x8000_0020 has extended AMD PQM/PQE feature information.
            0x8000_0020 => {
                // Since we're hiding PQM and PQE, provide an empty leaf here.
                // Features described in this leaf may relate to PQM or PQE, and
                // it's not immediately clear what to present if only one
                // feature is present.
                //
                // In any case, no CPU exists that supports only one of PQM or
                // PQE.
                set.insert(CpuidIdent::leaf(leaf), CpuidValues::default())?;
            }
            // Leaf 0x8000_0026 has extended AMD CPU topology information.
            0x8000_0026 => {
                // The vCPU topology is unrelated to the underlying hardware
                // topology, so hide the real topology for the time being.
                //
                // Hidden or not, it would be erroneous to use the default
                // querying behavior for this leaf. Querying the first host
                // subleaf and reporting leaf 0x8000_0026 as a normal leaf with
                // that data would result in that first topology subleaf being
                // provided for a guest's query of any subleaf. The APM's
                // guidance on how to query extended CPU topology would then
                // lead software to loop over all values of ECX querying
                // subleaves to enumerate a bogus topology:
                //
                // > The topology level is selected by the value passed to the
                // > instruction in ECX. To discover the topology of a system,
                // > software should execute CPUID Fn8000_0026 with increasing
                // > ECX values, starting with a value of zero, until the
                // > returned hierarchy level type (CPUID
                // > Fn8000_0026_ECX[LevelType]) is equal to zero
                set.insert(CpuidIdent::leaf(leaf), CpuidValues::default())?;
            }
            _ => {
                set.insert(CpuidIdent::leaf(leaf), query(leaf, 0)?)?;
            }
        }
    }

    Ok(set)
}

/// A possible source of CPUID information.
#[derive(Clone, Copy)]
pub enum CpuidSource {
    /// Create a temporary VM and ask bhyve what values it would return if one
    /// of its CPUs executed CPUID.
    BhyveDefault,

    /// Execute the CPUID instruction on the host.
    HostCpu,
}

/// Queries the supplied `source` for a "complete" set of CPUID values, i.e., a
/// full set of leaves and subleaves describing the CPU platform the selected
/// source exposes.
pub fn query_complete(
    source: CpuidSource,
) -> Result<CpuidSet, GetHostCpuidError> {
    let query: Box<dyn Fn(u32, u32) -> Result<_, _>> = match source {
        CpuidSource::BhyveDefault => {
            #[cfg(not(target_os = "linux"))]
            {
                let vm = Vm::new()?;
                if vm.api_version() >= bhyve_api::ApiVersion::V20 {
                    // Configure the query vCPU to advertise x2APIC support so
                    // VMs without a specific CPUID profile also get x2APIC.
                    vm.allow_x2apic()?;
                }
                Box::new(move |eax, ecx| vm.query(eax, ecx))
            }
            #[cfg(target_os = "linux")]
            {
                let kvm_cpuid = KvmCpuid::open()?;
                Box::new(move |eax, ecx| kvm_cpuid.query(eax, ecx))
            }
        }
        CpuidSource::HostCpu => {
            Box::new(|eax, ecx| Ok(query(CpuidIdent::subleaf(eax, ecx))))
        }
    };

    collect_cpuid(&query)
}

#[cfg(all(test, target_os = "linux"))]
mod test {
    use super::*;
    use crate::bits::HYPERVISOR_BASE_LEAF;

    fn assert_no_hypervisor_leaves(set: &CpuidSet) {
        assert!(!set.contains_leaf(HYPERVISOR_BASE_LEAF));
        for (ident, _) in set.iter() {
            assert!(
                !(0x4000_0000..=0x4000_FFFF).contains(&ident.leaf),
                "unexpected hypervisor leaf in base profile: {ident:?}"
            );
        }
    }

    fn assert_valid_xsave_subleaves(set: &CpuidSet) {
        let leaf1 = set.get(CpuidIdent::leaf(1)).expect("leaf 1 present");
        let xsave =
            Leaf1Ecx::from_bits_retain(leaf1.ecx).contains(Leaf1Ecx::XSAVE);
        if !xsave {
            return;
        }

        let sub0 = set
            .get(CpuidIdent::subleaf(0xD, 0))
            .expect("leaf 0xD subleaf 0 present when XSAVE supported");
        let sub1 = set
            .get(CpuidIdent::subleaf(0xD, 1))
            .expect("leaf 0xD subleaf 1 present when XSAVE supported");
        assert_ne!(sub0.eax, 0, "xcr0 supported mask should be non-zero");

        let xcr0_bits = u64::from(sub0.eax) | (u64::from(sub0.edx) << 32);
        let xss_bits = u64::from(sub1.ecx) | (u64::from(sub1.edx) << 32);
        let all_bits = xcr0_bits | xss_bits;
        for ecx in 2..64 {
            let present = set.get(CpuidIdent::subleaf(0xD, ecx)).is_some();
            assert_eq!(
                present,
                (all_bits & (1 << ecx)) != 0,
                "leaf 0xD subleaf {ecx} presence mismatch"
            );
        }
    }

    #[test]
    fn query_complete_host_cpu() {
        let set = query_complete(CpuidSource::HostCpu)
            .expect("HostCpu query_complete should succeed");

        let leaf0 = set.get(CpuidIdent::leaf(0)).expect("leaf 0 present");
        assert!(leaf0.eax > 0, "max standard leaf should be non-zero");
        assert_eq!(
            CpuidVendor::try_from(*leaf0).expect("recognized vendor"),
            set.vendor()
        );

        let leaf1 = set.get(CpuidIdent::leaf(1)).expect("leaf 1 present");
        assert_ne!(leaf1.eax, 0, "leaf 1 family/model/stepping non-zero");

        assert_no_hypervisor_leaves(&set);
        assert_valid_xsave_subleaves(&set);
    }

    #[test]
    fn query_complete_bhyve_default_via_kvm() {
        let host_set = query_complete(CpuidSource::HostCpu)
            .expect("HostCpu query_complete should succeed");
        let set = query_complete(CpuidSource::BhyveDefault)
            .expect("BhyveDefault (KVM) query_complete should succeed");

        let leaf0 = set.get(CpuidIdent::leaf(0)).expect("leaf 0 present");
        assert!(leaf0.eax > 0, "max standard leaf should be non-zero");
        assert_eq!(
            CpuidVendor::try_from(*leaf0).expect("recognized vendor"),
            set.vendor()
        );
        assert_eq!(set.vendor(), host_set.vendor());

        let leaf1 = set.get(CpuidIdent::leaf(1)).expect("leaf 1 present");
        assert_ne!(leaf1.eax, 0, "leaf 1 family/model/stepping non-zero");
        assert!(
            Leaf1Ecx::from_bits_retain(leaf1.ecx).contains(Leaf1Ecx::HV_GUEST),
            "leaf 1 ECX bit 31 (HV_GUEST) should be set"
        );

        // Ensure no hypervisor leaves (0x4000_xxxx) leak from KVM.
        assert_no_hypervisor_leaves(&set);

        // Verify valid XSAVE subleaves.
        assert_valid_xsave_subleaves(&set);

        // Verify PQM/PQE bits are masked off leaf 7 subleaf 0.
        if let Some(leaf7) = set.get(CpuidIdent::subleaf(7, 0)) {
            let masked = Leaf7Sub0Ebx::PQM | Leaf7Sub0Ebx::PQE;
            assert_eq!(leaf7.ebx & masked.bits(), 0);
        }

        // Verify extended base leaf and brand string leaves.
        let ext0 = set
            .get(CpuidIdent::leaf(EXTENDED_BASE_LEAF))
            .expect("leaf 0x8000_0000 present");
        assert!(ext0.eax >= 0x8000_0004);
        let brand_non_empty = (0x8000_0002..=0x8000_0004).any(|leaf| {
            set.get(CpuidIdent::leaf(leaf)).copied().unwrap_or_default()
                != CpuidValues::default()
        });
        let host_brand_non_empty = (0x8000_0002..=0x8000_0004).any(|leaf| {
            host_set.get(CpuidIdent::leaf(leaf)).copied().unwrap_or_default()
                != CpuidValues::default()
        });
        assert_eq!(brand_non_empty, host_brand_non_empty);
    }

    #[test]
    fn kvm_cpuid_filters_hypervisor_and_handles_brand_string() {
        let host_leaf0 = query(CpuidIdent::leaf(0));
        let raw = vec![
            kvm_api::kvm_cpuid_entry2 {
                function: 0,
                eax: 1,
                ebx: host_leaf0.ebx,
                ecx: host_leaf0.ecx,
                edx: host_leaf0.edx,
                ..Default::default()
            },
            kvm_api::kvm_cpuid_entry2 {
                function: 1,
                eax: 0x0001_0203,
                ecx: 0, // HV_GUEST intentionally clear
                ..Default::default()
            },
            // Hypervisor leaves that must be filtered out.
            kvm_api::kvm_cpuid_entry2 {
                function: 0x4000_0000,
                eax: 0x4000_0001,
                ebx: 0x4b4d_564b,
                ecx: 0x564b_4d56,
                edx: 0x0000_004d,
                ..Default::default()
            },
            kvm_api::kvm_cpuid_entry2 {
                function: 0x4000_0001,
                eax: 0x0100_0001,
                ..Default::default()
            },
            kvm_api::kvm_cpuid_entry2 {
                function: 0x8000_0000,
                eax: 0x8000_0004,
                ebx: host_leaf0.ebx,
                ecx: host_leaf0.ecx,
                edx: host_leaf0.edx,
                ..Default::default()
            },
            // Brand string leaves left zero by KVM -> should fall back to host.
            kvm_api::kvm_cpuid_entry2 {
                function: 0x8000_0002,
                ..Default::default()
            },
            kvm_api::kvm_cpuid_entry2 {
                function: 0x8000_0003,
                ..Default::default()
            },
            kvm_api::kvm_cpuid_entry2 {
                function: 0x8000_0004,
                ..Default::default()
            },
        ];

        let kvm_cpuid = KvmCpuid::from_raw(&raw);
        assert_eq!(
            kvm_cpuid.query(0x4000_0000, 0).unwrap(),
            CpuidValues::default()
        );
        let set = collect_cpuid(&|eax, ecx| kvm_cpuid.query(eax, ecx))
            .expect("collect_cpuid should succeed");

        assert_no_hypervisor_leaves(&set);
        let leaf1 = set.get(CpuidIdent::leaf(1)).expect("leaf 1 present");
        assert!(
            Leaf1Ecx::from_bits_retain(leaf1.ecx).contains(Leaf1Ecx::HV_GUEST)
        );
        for leaf in 0x8000_0002..=0x8000_0004 {
            assert_eq!(
                set.get(CpuidIdent::leaf(leaf)).copied(),
                Some(query(CpuidIdent::leaf(leaf)))
            );
        }

        // If KVM provides a non-zero brand string, preserve it verbatim
        // (including trailing zero leaves for short brand strings).
        let mut raw_custom_brand = raw;
        raw_custom_brand[5].eax = 0x5445_5354; // "TEST"
        let kvm_cpuid_custom = KvmCpuid::from_raw(&raw_custom_brand);
        assert_eq!(
            kvm_cpuid_custom.query(0x8000_0002, 0).unwrap().eax,
            0x5445_5354
        );
        assert_eq!(
            kvm_cpuid_custom.query(0x8000_0004, 0).unwrap(),
            CpuidValues::default()
        );
    }
}
