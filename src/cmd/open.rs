use anyhow::bail;

use crate::backend;
use crate::config::Config;
use crate::error::Result;
use crate::model::Registry;
use crate::state::StateDir;

/// Resolve the target, print its URL, then try the default browser — a
/// headless box just gets the URL; bails only on unknown/undiscovered target.
pub async fn run(target: String) -> Result<()> {
    let state = StateDir::new()?;
    let registry = Registry::load(&state)?;

    let Some(service) = registry.find(&target) else {
        bail!("no service matches '{target}'");
    };

    let Some(url) = service.public_url.as_deref() else {
        bail!("service '{}' has no public URL yet", service.name);
    };

    let config = Config::load_default()?;
    backend::is_allowed_public_url(service, &config)?;

    println!("{url}");

    match open::that(url) {
        Ok(()) => println!("(opened in your default browser)"),
        Err(_) => println!("(no graphical browser detected — open the URL above manually)"),
    }
    Ok(())
}
