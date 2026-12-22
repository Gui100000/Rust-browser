//! Web viewport texture binding supporting both zero-copy GPU textures (`egui-wgpu`)
//! and CPU RGBA8 upload fallback (`egui::TextureHandle`).

use std::collections::HashMap;
use std::fmt;

use crate::host::{
    FramePayloadRef, FrameSurfaceUpdate, MAX_CPU_RGBA_DIMENSION, TextureHandleId, UiHostError,
};

/// Well-known [`TextureHandleId`] reserved for the primary managed offscreen GPU web viewport
/// texture owned by [`super::WgpuEguiUiHost`].
pub const PRIMARY_GPU_VIEWPORT_HANDLE: TextureHandleId = TextureHandleId::new(1);

/// Managed offscreen `wgpu 30` texture (`Rgba8Unorm`, `STORAGE_BINDING | TEXTURE_BINDING | COPY_SRC`)
/// rendered into by `anyrender_vello` / `vello` and sampled zero-copy by `egui-wgpu`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct OffscreenGpuViewportTexture {
    _texture: wgpu::Texture,
    view: wgpu::TextureView,
    width: u32,
    height: u32,
    handle_id: TextureHandleId,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl fmt::Debug for OffscreenGpuViewportTexture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffscreenGpuViewportTexture")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("handle_id", &self.handle_id)
            .finish_non_exhaustive()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl OffscreenGpuViewportTexture {
    /// Allocates a new offscreen `wgpu::TextureFormat::Rgba8Unorm` texture suitable for Vello
    /// compute rendering (`STORAGE_BINDING`) and `egui-wgpu` sampling (`TEXTURE_BINDING`).
    #[must_use]
    pub fn new(device: &wgpu::Device, width: u32, height: u32, handle_id: TextureHandleId) -> Self {
        let clamped_w = width.clamp(1, MAX_CPU_RGBA_DIMENSION);
        let clamped_h = height.clamp(1, MAX_CPU_RGBA_DIMENSION);
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("rust-browser-vello-offscreen-viewport"),
            size: wgpu::Extent3d {
                width: clamped_w,
                height: clamped_h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::STORAGE_BINDING
                | wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        Self {
            _texture: texture,
            view,
            width: clamped_w,
            height: clamped_h,
            handle_id,
        }
    }

    /// Returns the offscreen texture's [`wgpu::TextureView`].
    #[must_use]
    pub const fn view(&self) -> &wgpu::TextureView {
        &self.view
    }

    /// Returns `(width, height)` in physical pixels.
    #[must_use]
    pub const fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Returns the associated [`TextureHandleId`].
    #[must_use]
    pub const fn handle_id(&self) -> TextureHandleId {
        self.handle_id
    }
}

/// Active frame binding displayed inside the central web content viewport.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ViewportSurfaceBinding {
    /// Zero-copy GPU texture registered on the shared `wgpu 30` device via `egui-wgpu`.
    GpuZeroCopy {
        /// Opaque browser-level texture identifier supplied by the web engine.
        handle_id: TextureHandleId,
        /// Registered [`egui::TextureId`] backed by a native `wgpu::TextureView`.
        egui_texture_id: egui::TextureId,
        /// Logical or physical width in pixels.
        width: u32,
        /// Logical or physical height in pixels.
        height: u32,
    },
    /// CPU RGBA8 pixel buffer uploaded to an `egui`-managed texture handle.
    CpuFallback {
        /// Uploaded [`egui::TextureId`].
        egui_texture_id: egui::TextureId,
        /// Frame width in physical pixels.
        width: u32,
        /// Frame height in physical pixels.
        height: u32,
    },
}

impl ViewportSurfaceBinding {
    /// Returns the [`egui::TextureId`] ready for painting with [`egui::Image`].
    #[must_use]
    pub const fn texture_id(self) -> egui::TextureId {
        match self {
            Self::GpuZeroCopy {
                egui_texture_id, ..
            }
            | Self::CpuFallback {
                egui_texture_id, ..
            } => egui_texture_id,
        }
    }

    /// Returns `(width, height)` of the bound viewport frame in pixels.
    #[must_use]
    pub const fn dimensions(self) -> (u32, u32) {
        match self {
            Self::GpuZeroCopy { width, height, .. } | Self::CpuFallback { width, height, .. } => {
                (width, height)
            }
        }
    }

    /// Returns `true` when this binding uses zero-copy GPU texture composition.
    #[must_use]
    pub const fn is_gpu_zero_copy(self) -> bool {
        matches!(self, Self::GpuZeroCopy { .. })
    }
}

impl fmt::Debug for ViewportSurfaceBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::GpuZeroCopy {
                handle_id,
                egui_texture_id,
                width,
                height,
            } => f
                .debug_struct("GpuZeroCopy")
                .field("handle_id", &handle_id)
                .field("egui_texture_id", &egui_texture_id)
                .field("width", &width)
                .field("height", &height)
                .finish(),
            Self::CpuFallback {
                egui_texture_id,
                width,
                height,
            } => f
                .debug_struct("CpuFallback")
                .field("egui_texture_id", &egui_texture_id)
                .field("width", &width)
                .field("height", &height)
                .finish(),
        }
    }
}

/// Manages zero-copy `wgpu 30` native texture registrations and CPU RGBA8 upload fallback
/// for the central web content viewport.
pub struct ViewportTextureStore {
    gpu_textures: HashMap<TextureHandleId, egui::TextureId>,
    cpu_texture: Option<egui::TextureHandle>,
    active_binding: Option<ViewportSurfaceBinding>,
    cpu_upload_count: u64,
    gpu_bind_count: u64,
}

impl Default for ViewportTextureStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ViewportTextureStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewportTextureStore")
            .field("registered_gpu_textures", &self.gpu_textures.len())
            .field("has_cpu_texture", &self.cpu_texture.is_some())
            .field("active_binding", &self.active_binding)
            .field("cpu_upload_count", &self.cpu_upload_count)
            .field("gpu_bind_count", &self.gpu_bind_count)
            .finish()
    }
}

impl ViewportTextureStore {
    /// Creates an empty [`ViewportTextureStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            gpu_textures: HashMap::new(),
            cpu_texture: None,
            active_binding: None,
            cpu_upload_count: 0,
            gpu_bind_count: 0,
        }
    }

    /// Registers (or updates in-place) a native `wgpu 30` texture view with `egui_wgpu::Renderer`
    /// for zero-copy composition under `handle_id`.
    pub fn register_wgpu_texture(
        &mut self,
        renderer: &mut egui_wgpu::Renderer,
        device: &wgpu::Device,
        handle_id: TextureHandleId,
        texture_view: &wgpu::TextureView,
        texture_filter: wgpu::FilterMode,
    ) -> egui::TextureId {
        if let Some(&existing_id) = self.gpu_textures.get(&handle_id) {
            renderer.update_egui_texture_from_wgpu_texture(
                device,
                texture_view,
                texture_filter,
                existing_id,
            );
            existing_id
        } else {
            let egui_id = renderer.register_native_texture(device, texture_view, texture_filter);
            self.gpu_textures.insert(handle_id, egui_id);
            egui_id
        }
    }

    /// Registers a pre-allocated [`egui::TextureId`] for `handle_id` (useful for custom
    /// compositors and headless unit tests without a live `wgpu::Device`).
    pub fn register_texture_id(
        &mut self,
        handle_id: TextureHandleId,
        egui_texture_id: egui::TextureId,
    ) {
        self.gpu_textures.insert(handle_id, egui_texture_id);
    }

    /// Unregisters a GPU texture handle and frees its binding in `egui_wgpu::Renderer` if present.
    pub fn unregister_wgpu_texture(
        &mut self,
        renderer: Option<&mut egui_wgpu::Renderer>,
        handle_id: TextureHandleId,
    ) -> bool {
        let Some(egui_id) = self.gpu_textures.remove(&handle_id) else {
            return false;
        };
        if let Some(renderer) = renderer {
            renderer.free_texture(&egui_id);
        }
        if matches!(
            self.active_binding,
            Some(ViewportSurfaceBinding::GpuZeroCopy {
                handle_id: active,
                ..
            }) if active == handle_id
        ) {
            self.active_binding = None;
        }
        true
    }

    /// Applies a [`FrameSurfaceUpdate`] to the viewport store, supporting both
    /// [`FramePayloadRef::GpuTexture`] zero-copy handles and [`FramePayloadRef::CpuRgba`]
    /// pixel upload fallback.
    pub fn apply_frame_update(
        &mut self,
        egui_ctx: &egui::Context,
        update: &FrameSurfaceUpdate<'_>,
    ) -> Result<ViewportSurfaceBinding, UiHostError> {
        if !update.payload.has_valid_byte_len() {
            return Err(UiHostError::InvalidFramePayloadLength {
                expected: update
                    .payload
                    .expected_rgba_byte_len()
                    .unwrap_or(usize::MAX),
                actual: update.payload.byte_len(),
            });
        }
        if let FramePayloadRef::CpuRgba { width, height, .. } = update.payload
            && (width > MAX_CPU_RGBA_DIMENSION || height > MAX_CPU_RGBA_DIMENSION)
        {
            return Err(UiHostError::FrameDimensionsExceedLimit {
                width,
                height,
                max_dimension: MAX_CPU_RGBA_DIMENSION,
            });
        }

        match update.payload {
            FramePayloadRef::GpuTexture(handle_id) => {
                let egui_texture_id = self
                    .gpu_textures
                    .get(&handle_id)
                    .copied()
                    .unwrap_or_else(|| egui::TextureId::User(handle_id.raw()));
                let binding = ViewportSurfaceBinding::GpuZeroCopy {
                    handle_id,
                    egui_texture_id,
                    width: update.viewport.width.max(1),
                    height: update.viewport.height.max(1),
                };
                self.active_binding = Some(binding);
                self.gpu_bind_count = self.gpu_bind_count.saturating_add(1);
                Ok(binding)
            }
            FramePayloadRef::CpuRgba {
                width,
                height,
                rgba_bytes,
            } => {
                let w = usize::try_from(width).unwrap_or(0);
                let h = usize::try_from(height).unwrap_or(0);
                let image = if w == 0 || h == 0 {
                    egui::ColorImage::filled([1, 1], egui::Color32::WHITE)
                } else {
                    egui::ColorImage::from_rgba_unmultiplied([w, h], rgba_bytes)
                };
                let handle = match self.cpu_texture.as_mut() {
                    Some(existing) => {
                        existing.set(image, egui::TextureOptions::LINEAR);
                        existing
                    }
                    None => self.cpu_texture.insert(egui_ctx.load_texture(
                        "rust_browser_cpu_viewport",
                        image,
                        egui::TextureOptions::LINEAR,
                    )),
                };
                let binding = ViewportSurfaceBinding::CpuFallback {
                    egui_texture_id: handle.id(),
                    width,
                    height,
                };
                self.active_binding = Some(binding);
                self.cpu_upload_count = self.cpu_upload_count.saturating_add(1);
                Ok(binding)
            }
        }
    }

    /// Returns the currently active [`ViewportSurfaceBinding`], if any frame has been presented.
    #[must_use]
    pub const fn active_binding(&self) -> Option<ViewportSurfaceBinding> {
        self.active_binding
    }

    /// Returns the number of registered GPU texture handles.
    #[must_use]
    pub fn registered_gpu_texture_count(&self) -> usize {
        self.gpu_textures.len()
    }

    /// Returns the cumulative number of zero-copy GPU texture bindings applied.
    #[must_use]
    pub const fn gpu_bind_count(&self) -> u64 {
        self.gpu_bind_count
    }

    /// Returns the cumulative number of CPU RGBA8 uploads performed.
    #[must_use]
    pub const fn cpu_upload_count(&self) -> u64 {
        self.cpu_upload_count
    }

    /// Clears the active viewport binding and CPU fallback texture (called on surface detach).
    pub fn clear_on_detach(&mut self) {
        self.active_binding = None;
        self.cpu_texture = None;
    }
}
