//! The safety contract, in code.
//!
//! DEMANDS.md section I: never reboot, shut down or sign out without explicit
//! owner approval; never stop or kill something the product does not own; never
//! touch a protected item; every mutation goes
//! preview -> approval -> snapshot -> execute -> verify -> audit -> undo.
//!
//! Two things are enforced here and nowhere else:
//!
//! * [`SafetyContract::evaluate`] is the single gate every mutation passes
//!   through. There is no "force" path that bypasses a refusal; a refused
//!   class has no code path at all in this build.
//! * Protected items are refused by name, before any approval is even asked
//!   for, so an approval token cannot authorise them.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{OfgError, Result};

/// Mutations that are always refused, whatever approval exists.
const REFUSED_CLASSES: &[MutationClass] = &[
    MutationClass::Reboot,
    MutationClass::Shutdown,
    MutationClass::SignOut,
    MutationClass::PowerState,
];

/// Windows services whose start type this product will never change. Stopping
/// any of them takes the machine down or locks the operator out.
pub const CRITICAL_SERVICES: &[&str] = &[
    "rpcss",
    "dcomlaunch",
    "rpceptmapper",
    "eventlog",
    "winmgmt",
    "samss",
    "lsm",
    "plugplay",
    "power",
    "profsvc",
    "schedule",
    "sens",
    "bfe",
    "mpssvc",
    "cryptsvc",
    "keyiso",
    "gpsvc",
    "staterepository",
    "usermanager",
    "nsi",
    "licensemanager",
    "trustedinstaller",
    "wuauserv",
    "appinfo",
    "systemeventsbroker",
    "brokerinfrastructure",
];

/// Registry prefixes that hold security posture. The product reports on them
/// but never writes them automatically.
pub const PROTECTED_REGISTRY_PREFIXES: &[&str] = &[
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BFE",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\MpsSvc",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SamSs",
    "HKLM\\SOFTWARE\\Microsoft\\Windows Defender",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutationClass {
    RegistryValue,
    ServiceStartType,
    ServiceState,
    EnvVar,
    StartupItem,
    ScheduledTask,
    Driver,
    ProcessStop,
    Reboot,
    Shutdown,
    SignOut,
    PowerState,
}

impl MutationClass {
    pub fn as_str(self) -> &'static str {
        match self {
            MutationClass::RegistryValue => "registry-value",
            MutationClass::ServiceStartType => "service-start-type",
            MutationClass::ServiceState => "service-state",
            MutationClass::EnvVar => "env-var",
            MutationClass::StartupItem => "startup-item",
            MutationClass::ScheduledTask => "scheduled-task",
            MutationClass::Driver => "driver",
            MutationClass::ProcessStop => "process-stop",
            MutationClass::Reboot => "reboot",
            MutationClass::Shutdown => "shutdown",
            MutationClass::SignOut => "sign-out",
            MutationClass::PowerState => "power-state",
        }
    }
}

/// A proposed change, described the way the gate needs to judge it.
#[derive(Clone, Debug)]
pub struct Mutation {
    pub class: MutationClass,
    /// Canonical address the change targets (`svc:Spooler`, `reg:HKCU\\...`).
    pub address: String,
    /// One line for the preview the operator sees.
    pub summary: String,
    /// True when the process/service is owned by this product.
    pub owned_by_product: bool,
}

impl Mutation {
    pub fn new(class: MutationClass, address: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            class,
            address: address.into(),
            summary: summary.into(),
            owned_by_product: false,
        }
    }

    pub fn owned(mut self) -> Self {
        self.owned_by_product = true;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// Inside an approval the operator already gave for this exact plan.
    Allow,
    /// Must be previewed and approved by name before it runs.
    NeedsApproval,
    /// Never, with a reason written for the operator.
    Refuse(String),
}

#[derive(Clone, Debug)]
pub struct SafetyContract {
    protected_services: BTreeSet<String>,
    protected_registry_prefixes: Vec<String>,
    protected_processes: BTreeSet<String>,
}

impl Default for SafetyContract {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl SafetyContract {
    pub fn with_defaults() -> Self {
        Self {
            protected_services: CRITICAL_SERVICES.iter().map(|s| s.to_lowercase()).collect(),
            protected_registry_prefixes: PROTECTED_REGISTRY_PREFIXES
                .iter()
                .map(|s| s.to_lowercase())
                .collect(),
            protected_processes: ["lsass", "csrss", "wininit", "winlogon", "services", "smss"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Add operator-defined protected services (config file). Defaults can be
    /// extended, never removed.
    pub fn extend_protected_services<I, S>(&mut self, names: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for name in names {
            self.protected_services.insert(name.as_ref().to_lowercase());
        }
    }

    pub fn is_protected_service(&self, name: &str) -> bool {
        self.protected_services.contains(&name.to_lowercase())
    }

    pub fn is_protected_registry(&self, address: &str) -> bool {
        let lowered = address.to_lowercase();
        let path = lowered.strip_prefix("reg:").unwrap_or(&lowered);
        self.protected_registry_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix))
    }

    /// The one gate. Everything that mutates the machine calls this first.
    pub fn evaluate(&self, mutation: &Mutation) -> Decision {
        if REFUSED_CLASSES.contains(&mutation.class) {
            return Decision::Refuse(format!(
                "{} is never performed by this product: power state changes stay an owner decision made outside OpsForge",
                mutation.class.as_str()
            ));
        }

        let service_name = mutation
            .address
            .strip_prefix("svc:")
            .or_else(|| mutation.address.strip_prefix("drv:"));

        let changes_service = matches!(
            mutation.class,
            MutationClass::ServiceStartType | MutationClass::ServiceState | MutationClass::Driver
        );
        if changes_service {
            if let Some(name) = service_name.filter(|name| self.is_protected_service(name)) {
                return Decision::Refuse(format!(
                    "{name} is on the protected list: changing it can lock the operator out or stop the machine"
                ));
            }
        }

        let process_name = mutation
            .address
            .strip_prefix("proc:")
            .unwrap_or(&mutation.address)
            .to_lowercase();

        match mutation.class {
            MutationClass::ServiceStartType | MutationClass::ServiceState | MutationClass::Driver => {}
            MutationClass::ProcessStop if !mutation.owned_by_product => {
                return Decision::Refuse(format!(
                    "{} is not owned by OpsForge, so it is never stopped without a manual owner action",
                    mutation.address
                ));
            }
            MutationClass::ProcessStop if self.protected_processes.contains(&process_name) => {
                return Decision::Refuse(format!("{process_name} is a protected system process"));
            }
            MutationClass::ProcessStop => {}
            MutationClass::RegistryValue | MutationClass::EnvVar
                if self.is_protected_registry(&mutation.address) =>
            {
                return Decision::Refuse(format!(
                    "{} holds security posture and is audited but never written by this product",
                    mutation.address
                ));
            }
            MutationClass::RegistryValue | MutationClass::EnvVar => {}
            _ => {}
        }

        Decision::NeedsApproval
    }

    /// Convenience for call sites that only need `Result`.
    pub fn require_approval(&self, mutation: &Mutation) -> Result<Decision> {
        match self.evaluate(mutation) {
            Decision::Refuse(reason) => Err(OfgError::SafetyRefused(reason)),
            other => Ok(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract() -> SafetyContract {
        SafetyContract::with_defaults()
    }

    #[test]
    fn power_actions_are_refused_outright() {
        for class in [
            MutationClass::Reboot,
            MutationClass::Shutdown,
            MutationClass::SignOut,
            MutationClass::PowerState,
        ] {
            let m = Mutation::new(class, "machine", "restart the machine");
            match contract().evaluate(&m) {
                Decision::Refuse(_) => {}
                other => panic!("{class:?} should be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn protected_services_cannot_be_changed() {
        let c = contract();
        let m = Mutation::new(
            MutationClass::ServiceStartType,
            "svc:RpcSs",
            "set start type to disabled",
        );
        assert!(matches!(c.evaluate(&m), Decision::Refuse(_)));

        let ok = Mutation::new(
            MutationClass::ServiceStartType,
            "svc:Spooler",
            "set start type to manual",
        );
        assert_eq!(c.evaluate(&ok), Decision::NeedsApproval);
    }

    #[test]
    fn foreign_processes_are_never_stopped() {
        let c = contract();
        let foreign = Mutation::new(MutationClass::ProcessStop, "proc:chrome", "stop chrome");
        assert!(matches!(c.evaluate(&foreign), Decision::Refuse(_)));

        let owned = Mutation::new(MutationClass::ProcessStop, "proc:ofg-agent", "restart the agent").owned();
        assert_eq!(c.evaluate(&owned), Decision::NeedsApproval);
    }

    #[test]
    fn security_posture_registry_is_read_only() {
        let c = contract();
        let m = Mutation::new(
            MutationClass::RegistryValue,
            "reg:HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa:LmCompatibilityLevel",
            "lower LM compatibility",
        );
        assert!(matches!(c.evaluate(&m), Decision::Refuse(_)));
    }

    #[test]
    fn ordinary_values_need_approval_not_refusal() {
        let c = contract();
        let m = Mutation::new(
            MutationClass::RegistryValue,
            "reg:HKCU\\Software\\OpsForge\\Sandbox:ValueA",
            "set ValueA",
        );
        assert_eq!(c.evaluate(&m), Decision::NeedsApproval);
        assert!(c.require_approval(&m).is_ok());
    }

    #[test]
    fn operator_extensions_add_protection() {
        let mut c = contract();
        c.extend_protected_services(["MyVendorAgent"]);
        assert!(c.is_protected_service("myvendoragent"));
        assert!(c.is_protected_service("RPCSS"));
    }
}
