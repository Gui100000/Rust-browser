//! Thread-local reusable rendering scratch state and embedded font context initialization for the
//! Pure-Rust vector rasterizer.

use std::cell::RefCell;
use std::sync::Arc;

use anyrender::{Glyph, ImageRenderer};
use anyrender_vello_cpu::VelloCpuImageRenderer;
use parley::fontique::{Collection, CollectionOptions, SourceCache};
use parley::{FontContext, GenericFamily, LayoutContext};
use vello_cpu::peniko::Blob;

use crate::render::vector_cache::BoundedLayoutCache;

use super::analysis::GraphAnalysisScratch;

/// Embedded Liberation Sans Regular TTF font (SIL Open Font License 1.1; see
/// `crates/web-engine/assets/LiberationSans-LICENSE.txt`).
static EMBEDDED_SANS_FONT: &[u8] = include_bytes!("../../../assets/LiberationSans-Regular.ttf");

/// Maximum viewport pixel area (`2048x2048` = 4 Mi pixels) for which a [`RenderContext`] and
/// [`Pixmap`] are retained in thread-local scratch across frames. Larger one-off captures render
/// normally without retaining oversized tile buffers indefinitely.
const MAX_CACHED_RENDER_CONTEXT_PIXELS: u32 = 2048 * 2048;

thread_local! {
    static VECTOR_RENDER_SCRATCH: RefCell<VectorRenderScratch> =
        RefCell::new(VectorRenderScratch::new());
}

/// Thread-local reusable rendering state for [`super::rasterize_rgba_vector_into`] and
/// [`super::paint_scene_vector`].
pub(in crate::render) struct VectorRenderScratch {
    pub(in crate::render) font_cx: FontContext,
    pub(in crate::render) layout_cx: LayoutContext<()>,
    cpu_renderer: Option<(VelloCpuImageRenderer, u16, u16)>,
    last_pixmap_dims: Option<(u16, u16)>,
    pub(in crate::render) glyph_buf: Vec<Glyph>,
    pub(in crate::render) bold_glyph_buf: Vec<Glyph>,
    pub(in crate::render) layout_cache: BoundedLayoutCache,
    pub(super) graph_analysis: GraphAnalysisScratch,
}

impl VectorRenderScratch {
    pub(super) fn new() -> Self {
        Self {
            font_cx: create_embedded_font_context(),
            layout_cx: LayoutContext::new(),
            cpu_renderer: None,
            last_pixmap_dims: None,
            glyph_buf: Vec::new(),
            bold_glyph_buf: Vec::new(),
            layout_cache: BoundedLayoutCache::default(),
            graph_analysis: GraphAnalysisScratch::default(),
        }
    }

    pub(super) fn take_or_create_cpu_renderer(
        &mut self,
        width: u16,
        height: u16,
    ) -> VelloCpuImageRenderer {
        match self.cpu_renderer.take() {
            Some((mut renderer, cached_w, cached_h)) if cached_w == width && cached_h == height => {
                renderer.reset();
                renderer
            }
            _ => VelloCpuImageRenderer::new(u32::from(width), u32::from(height)),
        }
    }

    pub(super) fn restore_cpu_renderer(
        &mut self,
        renderer: VelloCpuImageRenderer,
        width: u16,
        height: u16,
    ) {
        if u32::from(width) * u32::from(height) <= MAX_CACHED_RENDER_CONTEXT_PIXELS {
            self.cpu_renderer = Some((renderer, width, height));
            self.last_pixmap_dims = Some((width, height));
        }
    }
}

/// Executes `f` with a mutable borrow of the thread-local [`VectorRenderScratch`], falling back to
/// a temporary instance if the thread-local cell is already borrowed re-entrantly.
pub(super) fn with_vector_render_scratch<R>(f: impl FnOnce(&mut VectorRenderScratch) -> R) -> R {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        if let Ok(mut scratch) = cell.try_borrow_mut() {
            f(&mut scratch)
        } else {
            let mut fallback = VectorRenderScratch::new();
            f(&mut fallback)
        }
    })
}

/// Constructs an isolated in-memory [`FontContext`] populated solely with the embedded
/// `LiberationSans-Regular.ttf` font (zero filesystem or Fontconfig lookups).
fn create_embedded_font_context() -> FontContext {
    let mut collection = Collection::new(CollectionOptions {
        shared: false,
        system_fonts: false,
    });
    let registered = collection.register_fonts(Blob::new(Arc::new(EMBEDDED_SANS_FONT)), None);
    let family_ids: Vec<_> = registered.into_iter().map(|(id, _)| id).collect();
    if !family_ids.is_empty() {
        for generic in [
            GenericFamily::SansSerif,
            GenericFamily::SystemUi,
            GenericFamily::Serif,
            GenericFamily::Monospace,
        ] {
            collection.set_generic_families(generic, family_ids.iter().copied());
        }
    }
    FontContext {
        collection,
        source_cache: SourceCache::default(),
    }
}

#[cfg(test)]
pub(in crate::render) fn test_scratch_stats() -> (Option<(u16, u16)>, usize) {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        let scratch = cell.borrow();
        let dims = scratch.cpu_renderer.as_ref().map(|(_, w, h)| (*w, *h));
        (dims, scratch.layout_cache.len())
    })
}

#[cfg(test)]
pub(in crate::render) fn test_pixmap_dims() -> Option<(u16, u16)> {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        let scratch = cell.borrow();
        scratch.last_pixmap_dims
    })
}

#[cfg(test)]
pub(in crate::render) fn test_with_borrowed_scratch<F: FnOnce()>(f: F) {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        let _guard = cell.borrow_mut();
        f();
    });
}
