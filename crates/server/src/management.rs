use std::sync::Arc;
use tokio::sync::Semaphore;
const OPERATIONS: usize = 4;
pub(crate) struct Operations(pub Arc<Semaphore>);
impl Default for Operations {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(OPERATIONS)))
    }
}
impl Operations {
    pub(crate) fn idle(&self) -> bool {
        self.0.available_permits() == OPERATIONS
    }
}
