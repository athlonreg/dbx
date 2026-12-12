use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::event::AuditEvent;

/// 审计 sink 运行统计，用于暴露给管理接口与日志。
#[derive(Debug, Default)]
pub struct AuditStats {
    pub written: AtomicU64,
    pub dropped: AtomicU64,
    pub write_errors: AtomicU64,
}

impl AuditStats {
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }
}

/// 审计落盘器。
///
/// 内部持有一个有界 channel 与一个后台刷盘任务：
/// - [`AuditSink::record`] 永不阻塞、永不失败（channel 满则丢弃并计数）。
/// - 后台任务按天分文件，批量追加 JSON Lines。
///
/// 丢弃而非阻塞是刻意的：审计绝不能因为磁盘慢而拖垮业务请求。
#[derive(Clone)]
pub struct AuditSink {
    tx: mpsc::Sender<AuditEvent>,
    stats: Arc<AuditStats>,
}

const CHANNEL_CAPACITY: usize = 4096;
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const MAX_BATCH: usize = 256;

impl AuditSink {
    /// 启动 sink，`dir` 为审计日志目录（不存在则创建）。
    pub async fn start(dir: impl AsRef<Path>) -> std::io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        tokio::fs::create_dir_all(&dir).await?;

        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let stats = Arc::new(AuditStats::default());

        tokio::spawn(writer_loop(dir, rx, stats.clone()));

        Ok(Self { tx, stats })
    }

    /// 记录一条事件。channel 满时丢弃并计数，绝不阻塞调用方。
    pub fn record(&self, event: AuditEvent) {
        if self.tx.try_send(event).is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> Arc<AuditStats> {
        self.stats.clone()
    }

    /// 关闭 sink 并等待后台任务把队列中剩余事件写完。
    ///
    /// 由于 `AuditSink` 实现 `Clone`，此方法只对当前持有者有效；
    /// 真正的停止以所有 clone 被 drop 后 channel 关闭为准。
    pub async fn shutdown(&self) {
        // 给后台任务一个刷盘窗口；不强制 join，避免与其它 clone 竞争。
        tokio::time::sleep(FLUSH_INTERVAL + Duration::from_millis(50)).await;
    }
}

/// 后台刷盘任务。
async fn writer_loop(dir: PathBuf, mut rx: mpsc::Receiver<AuditEvent>, stats: Arc<AuditStats>) {
    let mut buffer: Vec<AuditEvent> = Vec::with_capacity(MAX_BATCH);
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);

    loop {
        tokio::select! {
            maybe = rx.recv() => match maybe {
                Some(event) => {
                    buffer.push(event);
                    if buffer.len() >= MAX_BATCH {
                        flush(&dir, &mut buffer, &stats).await;
                    }
                }
                None => {
                    // 所有发送端已关闭：写完剩余事件后退出
                    flush(&dir, &mut buffer, &stats).await;
                    break;
                }
            },
            _ = ticker.tick() => {
                if !buffer.is_empty() {
                    flush(&dir, &mut buffer, &stats).await;
                }
            }
        }
    }
}

async fn flush(dir: &Path, buffer: &mut Vec<AuditEvent>, stats: &AuditStats) {
    if buffer.is_empty() {
        return;
    }
    let path = daily_file(dir, chrono::Local::now().date_naive());
    let mut payload = String::new();
    for event in buffer.iter() {
        match serde_json::to_string(event) {
            Ok(line) => {
                payload.push_str(&line);
                payload.push('\n');
            }
            Err(_) => {
                stats.write_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let count = buffer.len() as u64;
    buffer.clear();

    match append(&path, payload.as_bytes()).await {
        Ok(()) => {
            stats.written.fetch_add(count, Ordering::Relaxed);
        }
        Err(e) => {
            stats.write_errors.fetch_add(count, Ordering::Relaxed);
            log_stderr(&path, &e);
        }
    }
}

async fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new().create(true).append(true).open(path).await?;
    file.write_all(bytes).await?;
    file.flush().await
}

fn daily_file(dir: &Path, date: chrono::NaiveDate) -> PathBuf {
    dir.join(format!("audit-{}.jsonl", date.format("%Y-%m-%d")))
}

/// 审计写盘失败时用 stderr 兜底告警（不依赖上层 logging 初始化）。
fn log_stderr(path: &Path, error: &std::io::Error) {
    eprintln!("[dbx-audit] 写入 {} 失败: {error}", path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writes_events_to_daily_file() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::start(dir.path()).await.unwrap();

        sink.record(AuditEvent::new("alice", "u_1", "auth.login", "ok").with_status(200));
        sink.record(AuditEvent::new("alice", "u_1", "connection.create", "ok").with_status(200));
        drop(sink.clone());
        // 触发刷盘
        tokio::time::sleep(FLUSH_INTERVAL + Duration::from_millis(100)).await;

        let file = daily_file(dir.path(), chrono::Local::now().date_naive());
        let content = std::fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["action"], "auth.login");
    }

    #[tokio::test]
    async fn stats_count_written_events() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::start(dir.path()).await.unwrap();
        let stats = sink.stats();

        for _ in 0..5 {
            sink.record(AuditEvent::new("bob", "u_2", "query/execute", "ok"));
        }
        tokio::time::sleep(FLUSH_INTERVAL + Duration::from_millis(100)).await;
        assert_eq!(stats.written(), 5);
        assert_eq!(stats.dropped(), 0);
    }

    #[tokio::test]
    async fn daily_file_name_is_zero_padded() {
        let date = chrono::NaiveDate::from_ymd_opt(2026, 1, 5).unwrap();
        let path = daily_file(Path::new("/tmp/audit"), date);
        assert!(path.to_string_lossy().ends_with("audit-2026-01-05.jsonl"));
    }
}
