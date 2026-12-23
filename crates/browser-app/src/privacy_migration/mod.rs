//! Privacy data erasure, session rotation, 4-channel document normalization, lifecycle hooks,
//! `SKILL.md` registry loading, and portable/encrypted migration bundles for [`BrowserApp`].

mod erasure;
mod migration;
mod normalization_skills;

#[cfg(doc)]
use crate::BrowserApp;

#[cfg(feature = "desktop-profiles")]
pub(crate) use normalization_skills::load_skills_from_dir_into;
