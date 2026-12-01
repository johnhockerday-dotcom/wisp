use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::size_of;
use thiserror::Error;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("Win32 ToolHelp snapshot failed: {0}")]
    SnapshotFailed(String),
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessMemoryInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub working_set_bytes: u64,
    pub working_set_mb: f64,
    pub is_webview2: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTreeMemorySnapshot {
    pub root_pid: u32,
    pub process_count: usize,
    pub webview2_process_count: usize,
    pub total_working_set_bytes: u64,
    pub total_working_set_mb: f64,
    pub processes: Vec<ProcessMemoryInfo>,
}

#[derive(Debug, Clone)]
struct ToolHelpProcess {
    pid: u32,
    parent_pid: u32,
    name: String,
}

fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn enumerate_all_processes() -> Result<Vec<ToolHelpProcess>, MemoryError> {
    let snapshot = unsafe {
        CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| MemoryError::SnapshotFailed(e.to_string()))?
    };
    let _guard = HandleGuard(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut result = Vec::new();
    let first_ok = unsafe { Process32FirstW(snapshot, &raw mut entry).is_ok() };
    if !first_ok {
        return Ok(result);
    }

    loop {
        result.push(ToolHelpProcess {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            name: utf16_cstr_to_string(&entry.szExeFile),
        });
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if unsafe { Process32NextW(snapshot, &raw mut entry).is_err() } {
            break;
        }
    }

    Ok(result)
}

fn read_process_working_set(pid: u32) -> Option<u64> {
    let handle = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid)
            .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid))
            .ok()?
    };
    let _guard = HandleGuard(handle);

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };

    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &raw mut counters,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
        .as_bool()
    };
    if ok {
        Some(counters.WorkingSetSize as u64)
    } else {
        None
    }
}

pub fn collect_current_process_tree_memory() -> Result<ProcessTreeMemorySnapshot, MemoryError> {
    let root_pid = unsafe { GetCurrentProcessId() };
    collect_process_tree_memory(root_pid)
}

pub fn collect_process_tree_memory(root_pid: u32) -> Result<ProcessTreeMemorySnapshot, MemoryError> {
    let all = enumerate_all_processes()?;
    let mut by_pid: HashMap<u32, ToolHelpProcess> = HashMap::with_capacity(all.len());
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();

    for proc_info in all {
        children
            .entry(proc_info.parent_pid)
            .or_default()
            .push(proc_info.pid);
        by_pid.insert(proc_info.pid, proc_info);
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut tree_pids = Vec::new();

    visited.insert(root_pid);
    queue.push_back(root_pid);

    while let Some(pid) = queue.pop_front() {
        tree_pids.push(pid);
        if let Some(child_pids) = children.get(&pid) {
            for &child_pid in child_pids {
                if visited.insert(child_pid) {
                    queue.push_back(child_pid);
                }
            }
        }
    }

    let mut processes = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut webview2_count: usize = 0;

    for pid in tree_pids {
        let (parent_pid, name) = match by_pid.get(&pid) {
            Some(info) => (info.parent_pid, info.name.clone()),
            None if pid == root_pid => (0, "current-process".to_string()),
            None => continue,
        };
        let is_webview2 = name.eq_ignore_ascii_case("msedgewebview2.exe");
        let working_set_bytes = read_process_working_set(pid).unwrap_or(0);
        if is_webview2 {
            webview2_count += 1;
        }
        total_bytes = total_bytes.saturating_add(working_set_bytes);
        processes.push(ProcessMemoryInfo {
            pid,
            parent_pid,
            name,
            working_set_bytes,
            working_set_mb: round_mb(working_set_bytes),
            is_webview2,
        });
    }

    Ok(ProcessTreeMemorySnapshot {
        root_pid,
        process_count: processes.len(),
        webview2_process_count: webview2_count,
        total_working_set_bytes: total_bytes,
        total_working_set_mb: round_mb(total_bytes),
        processes,
    })
}

fn round_mb(bytes: u64) -> f64 {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    (mb * 100.0).round() / 100.0
}
