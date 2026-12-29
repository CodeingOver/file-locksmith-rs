//! Process safety classification (Normal, Explorer, Critical Windows processes).

use crate::ProcessRisk;

const CRITICAL_PROCESS_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "idle",
    "registry",
    "memory compression",
    "secure system",
    "ntoskrnl.exe",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "svchost.exe",
    "sihost.exe",
    "wudfhost.exe",
    "audiodg.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "conhost.exe",
    "dllhost.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "sgrmbroker.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "vmmem",
    "vmmemwsl",
];

/// Classifies a process by PID and image name to guide UI warnings and CLI safety checks.
pub fn classify_process(pid: u32, process_name: &str) -> ProcessRisk {
    if pid == 0 || pid == 4 {
        return ProcessRisk::Critical;
    }

    let lower = process_name.trim().to_ascii_lowercase();
    if lower == "explorer.exe" {
        return ProcessRisk::Explorer;
    }

    if CRITICAL_PROCESS_NAMES.contains(&lower.as_str()) {
        return ProcessRisk::Critical;
    }

    ProcessRisk::Normal
}

/// Returns a concise human-readable safety warning for risky processes.
pub fn risk_warning(risk: ProcessRisk, process_name: &str) -> Option<String> {
    match risk {
        ProcessRisk::Normal => None,
        ProcessRisk::Explorer => Some(format!(
            "{process_name} manages the Windows taskbar and desktop. Use \"Restart Explorer\" to safely release locks and reload the shell."
        )),
        ProcessRisk::Critical => Some(format!(
            "{process_name} is a core Windows system process. Ending it may cause system instability, data loss, or a blue screen (BSOD)."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_system_and_explorer_processes() {
        assert_eq!(classify_process(0, ""), ProcessRisk::Critical);
        assert_eq!(classify_process(4, "System"), ProcessRisk::Critical);
        assert_eq!(classify_process(1234, "LSASS.EXE"), ProcessRisk::Critical);
        assert_eq!(classify_process(5678, "csrss.exe"), ProcessRisk::Critical);
        assert_eq!(classify_process(7777, "vmmemWSL"), ProcessRisk::Critical);
        assert_eq!(
            classify_process(4242, "Explorer.EXE"),
            ProcessRisk::Explorer
        );
        assert_eq!(classify_process(9999, "notepad.exe"), ProcessRisk::Normal);
    }

    #[test]
    fn provides_warnings_only_for_non_normal_processes() {
        assert!(risk_warning(ProcessRisk::Normal, "code.exe").is_none());
        assert!(risk_warning(ProcessRisk::Explorer, "explorer.exe").is_some());
        assert!(risk_warning(ProcessRisk::Critical, "svchost.exe").is_some());
    }
}
