//! Single-use main-thread `winit 0.30` desktop event-loop entrypoints and
//! [`winit::application::ApplicationHandler`] implementation for [`WgpuEguiUiHost`].

use crate::host::{FrameSurfaceUpdate, UiHost, UiHostCommand};
use crate::shell::HeadlessUiShell;

use super::super::chrome::ChromeRenderAction;
use super::super::{WgpuEguiUiHost, WgpuHostError, WgpuHostEvent};
use super::{DesktopLoopCallbackEvent, WgpuHostProxy};

impl WgpuEguiUiHost {
    /// Runs the single-use main-thread `winit 0.30` event loop driving this [`WgpuEguiUiHost`],
    /// exposing [`WgpuHostProxy`] via [`DesktopLoopCallbackEvent::ProxyReady`] before
    /// `EventLoop::run_app` starts and forwarding frame actions and window resizes.
    ///
    /// # Errors
    /// Returns [`WgpuHostError`] if the single-use `winit::EventLoop`, native window, or `wgpu`
    /// surface cannot be initialized.
    pub fn run_desktop_event_loop_with_handler<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        mut on_event: F,
    ) -> Result<(), WgpuHostError>
    where
        F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
    {
        let event_loop = winit::event_loop::EventLoop::<WgpuHostEvent>::with_user_event()
            .build()
            .map_err(|err| WgpuHostError::EventLoopCreation(err.to_string()))?;
        let raw_proxy = event_loop.create_proxy();
        let host_proxy = WgpuHostProxy::from_event_loop_proxy(raw_proxy.clone());

        on_event(shell, DesktopLoopCallbackEvent::ProxyReady, &host_proxy);

        let mut runner = DesktopEventLoopRunner {
            host: self,
            shell,
            raw_proxy,
            host_proxy,
            on_event: &mut on_event,
            init_error: None,
            first_frame_presented: false,
        };
        event_loop
            .run_app(&mut runner)
            .map_err(|err| WgpuHostError::EventLoopCreation(err.to_string()))?;

        if let Some(err) = runner.init_error {
            return Err(err);
        }
        Ok(())
    }

    /// Runs the single-use main-thread `winit 0.30` event loop driving this [`WgpuEguiUiHost`].
    ///
    /// Invokes `on_frame_actions` whenever interactive chrome controls emit [`ChromeRenderAction`]s.
    /// Callers that also need [`WgpuHostProxy`] and resize callbacks should use
    /// [`Self::run_desktop_event_loop_with_handler`].
    ///
    /// # Errors
    /// Returns [`WgpuHostError`] if the single-use `winit::EventLoop`, native window, or `wgpu`
    /// surface cannot be initialized.
    pub fn run_desktop_event_loop<F>(
        &mut self,
        shell: &mut HeadlessUiShell,
        mut on_frame_actions: F,
    ) -> Result<(), WgpuHostError>
    where
        F: FnMut(&mut HeadlessUiShell, &[ChromeRenderAction]),
    {
        self.run_desktop_event_loop_with_handler(shell, |live_shell, event, _proxy| {
            if let DesktopLoopCallbackEvent::FrameActions(actions) = event {
                on_frame_actions(live_shell, actions);
            }
        })
    }
}

struct DesktopEventLoopRunner<'a, F> {
    host: &'a mut WgpuEguiUiHost,
    shell: &'a mut HeadlessUiShell,
    raw_proxy: winit::event_loop::EventLoopProxy<WgpuHostEvent>,
    host_proxy: WgpuHostProxy,
    on_event: &'a mut F,
    init_error: Option<WgpuHostError>,
    first_frame_presented: bool,
}

impl<F> DesktopEventLoopRunner<'_, F>
where
    F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
{
    fn flush_host_events(&mut self) {
        let _ = self.host.drain_host_events_to_callback(
            self.shell,
            &self.host_proxy,
            &mut *self.on_event,
        );
    }
}

impl<F> winit::application::ApplicationHandler<WgpuHostEvent> for DesktopEventLoopRunner<'_, F>
where
    F: FnMut(&mut HeadlessUiShell, DesktopLoopCallbackEvent<'_>, &WgpuHostProxy),
{
    fn resumed(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        if let Err(err) =
            self.host
                .initialize_desktop_surface(event_loop, self.raw_proxy.clone(), self.shell)
        {
            self.init_error = Some(err);
            self.flush_host_events();
            event_loop.exit();
        } else {
            self.flush_host_events();
            super::super::dispatch_surface_initialized_events(
                self.shell,
                &self.host_proxy,
                &mut *self.on_event,
                || {
                    if let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                },
            );
        }
    }

    fn user_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        event: WgpuHostEvent,
    ) {
        match event {
            WgpuHostEvent::UiCommand(UiHostCommand::Shutdown) => {
                self.host
                    .accesskit_adapter
                    .detach_accessibility_adapter(self.shell);
                let _ = self.host.apply_command(UiHostCommand::Shutdown);
                self.flush_host_events();
                event_loop.exit();
            }
            WgpuHostEvent::UiCommand(UiHostCommand::DetachSurface) => {
                self.host
                    .accesskit_adapter
                    .detach_accessibility_adapter(self.shell);
                let _ = self.host.detach_surface();
                self.flush_host_events();
            }
            WgpuHostEvent::UiCommand(UiHostCommand::AttachSurface { viewport, stack }) => {
                self.host.config.graphics_profile = stack;
                self.host.config.initial_viewport = viewport;
                if let Err(err) = self.host.initialize_desktop_surface(
                    event_loop,
                    self.raw_proxy.clone(),
                    self.shell,
                ) {
                    self.init_error = Some(err);
                    self.flush_host_events();
                } else {
                    self.flush_host_events();
                    super::super::dispatch_surface_initialized_events(
                        self.shell,
                        &self.host_proxy,
                        &mut *self.on_event,
                        || {
                            if let Some(gpu) = &self.host.gpu_surface {
                                gpu.window.request_redraw();
                            }
                        },
                    );
                }
            }
            WgpuHostEvent::UiCommand(other) => {
                let _ = self.host.apply_command(other);
                self.flush_host_events();
            }
            WgpuHostEvent::PresentCpuRgbaFrame(frame) => {
                let update = FrameSurfaceUpdate::cpu_rgba(
                    frame.viewport,
                    frame.width,
                    frame.height,
                    &frame.rgba_bytes,
                    Vec::new(),
                    frame.frame_sequence,
                );
                let _ = self.host.present_frame(&update);
                frame.recycle_buffer();
                self.flush_host_events();
            }
            WgpuHostEvent::PresentGpuViewportFrame(frame) => {
                let gpu_presented = matches!(
                    self.host.render_offscreen_gpu_viewport(
                        frame.viewport,
                        frame.width,
                        frame.height,
                        frame.frame_sequence,
                        frame.render_gpu,
                    ),
                    Ok(true)
                );
                if !gpu_presented {
                    let (w, h, rgba) = (frame.fallback_cpu_rgba)();
                    let update = FrameSurfaceUpdate::cpu_rgba(
                        frame.viewport,
                        w,
                        h,
                        &rgba,
                        Vec::new(),
                        frame.frame_sequence,
                    );
                    let _ = self.host.present_frame(&update);
                }
                self.flush_host_events();
            }
            WgpuHostEvent::AccessKit(ak_event) => match ak_event.window_event {
                accesskit_winit::WindowEvent::InitialTreeRequested => {
                    let _ = self
                        .host
                        .accesskit_adapter
                        .reactivate_and_push_initial_tree(self.shell);
                }
                accesskit_winit::WindowEvent::AccessibilityDeactivated => {
                    self.host
                        .accesskit_adapter
                        .deactivate_accessibility_tree(self.shell);
                }
                accesskit_winit::WindowEvent::ActionRequested(request) => {
                    let _ = self.host.dispatch_accesskit_action_event(
                        self.shell,
                        &request,
                        &self.host_proxy,
                        &mut *self.on_event,
                    );
                    if let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                }
            },
            WgpuHostEvent::AppWakeup => {
                (self.on_event)(
                    self.shell,
                    DesktopLoopCallbackEvent::BackgroundWakeup,
                    &self.host_proxy,
                );
                let _ = self.host.sync_window_title_for_shell(self.shell);
                let _ = self.host.accesskit_adapter.flush_pending();
                if let Some(gpu) = &self.host.gpu_surface {
                    gpu.window.request_redraw();
                }
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        _window_id: winit::window::WindowId,
        event: winit::event::WindowEvent,
    ) {
        if let Some(gpu) = self.host.gpu_surface.as_ref() {
            self.host
                .accesskit_adapter
                .process_window_event(Some(&gpu.window), &event);
        }
        if let Some(gpu) = self.host.gpu_surface.as_mut() {
            let response = gpu.egui_state.on_window_event(&gpu.window, &event);
            if response.repaint {
                gpu.window.request_redraw();
            }
        }

        match event {
            winit::event::WindowEvent::CloseRequested => {
                self.host
                    .record_event(crate::host::UiHostEvent::WindowCloseRequested);
                self.host
                    .accesskit_adapter
                    .detach_accessibility_adapter(self.shell);
                let _ = self.host.detach_surface();
                self.flush_host_events();
                event_loop.exit();
            }
            winit::event::WindowEvent::Resized(new_size) => {
                if let Some(scale) = self
                    .host
                    .gpu_surface
                    .as_ref()
                    .map(|gpu| gpu.window.scale_factor() as f32)
                {
                    let shell = &mut *self.shell;
                    let host_proxy = &self.host_proxy;
                    let on_event = &mut *self.on_event;
                    let _ = self.host.handle_window_resized(
                        new_size.width,
                        new_size.height,
                        scale,
                        |viewport| {
                            on_event(
                                shell,
                                DesktopLoopCallbackEvent::ViewportResized(viewport),
                                host_proxy,
                            );
                        },
                    );
                    let _ = self.host.accesskit_adapter.flush_pending();
                    self.flush_host_events();
                }
            }
            winit::event::WindowEvent::ScaleFactorChanged {
                scale_factor,
                mut inner_size_writer,
            } => {
                if let Some(inner_size) = self
                    .host
                    .gpu_surface
                    .as_ref()
                    .map(|gpu| gpu.window.inner_size())
                {
                    let new_scale = scale_factor as f32;
                    let (_target_viewport, target_phys_w, target_phys_h) =
                        self.host.plan_scale_factor_transition(
                            inner_size.width,
                            inner_size.height,
                            new_scale,
                        );
                    let _ = inner_size_writer.request_inner_size(winit::dpi::PhysicalSize::new(
                        target_phys_w,
                        target_phys_h,
                    ));
                    let shell = &mut *self.shell;
                    let host_proxy = &self.host_proxy;
                    let on_event = &mut *self.on_event;
                    let _ = self.host.handle_scale_factor_changed(
                        inner_size.width,
                        inner_size.height,
                        new_scale,
                        |viewport| {
                            on_event(
                                shell,
                                DesktopLoopCallbackEvent::ViewportResized(viewport),
                                host_proxy,
                            );
                        },
                    );
                    self.flush_host_events();
                    if let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                }
            }
            winit::event::WindowEvent::ThemeChanged(theme) => {
                let prefers_dark = matches!(theme, winit::window::Theme::Dark);
                let host_proxy = &self.host_proxy;
                let on_event = &mut *self.on_event;
                self.host
                    .handle_theme_changed(self.shell, prefers_dark, |live_shell, dark| {
                        on_event(
                            live_shell,
                            DesktopLoopCallbackEvent::ThemeChanged { prefers_dark: dark },
                            host_proxy,
                        );
                    });
                if let Some(gpu) = &self.host.gpu_surface {
                    gpu.window.request_redraw();
                }
            }
            winit::event::WindowEvent::RedrawRequested => {
                if let Ok(outcome) = self.host.render_desktop_gpu_frame(self.shell) {
                    let _ = super::super::dispatch_first_frame_presented_once(
                        self.shell,
                        outcome.presented,
                        &mut self.first_frame_presented,
                        &self.host_proxy,
                        &mut *self.on_event,
                    );
                    let dispatched = self.host.dispatch_post_frame_actions(
                        self.shell,
                        &outcome.render_result,
                        &self.host_proxy,
                        &mut *self.on_event,
                    );
                    let _ = self.host.sync_window_title_for_shell(self.shell);
                    if dispatched && let Some(gpu) = &self.host.gpu_surface {
                        gpu.window.request_redraw();
                    }
                }
            }
            _ => {}
        }
    }
}
