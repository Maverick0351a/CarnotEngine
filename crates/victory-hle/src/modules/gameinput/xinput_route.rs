//! Native mouse input shares the gameplay pad; the legacy sampler keeps
//! XInput available only for navigating F1.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum XInputRoute {
    Gameplay,
    MenuOnly,
    Off,
}

impl XInputRoute {
    pub(super) fn for_poll(dualsense_only: bool, native_mouse: bool, mnk_bindings: bool) -> Self {
        if dualsense_only {
            Self::Off
        } else if !native_mouse && mnk_bindings {
            Self::MenuOnly
        } else {
            Self::Gameplay
        }
    }
}

#[cfg(test)]
mod tests {
    use super::XInputRoute;

    #[test]
    fn native_mnk_keeps_xinput_in_gameplay_with_bindings_loaded() {
        assert_eq!(XInputRoute::for_poll(false, true, true), XInputRoute::Gameplay);
    }

    #[test]
    fn legacy_mnk_keeps_xinput_for_the_menu_only() {
        assert_eq!(XInputRoute::for_poll(false, false, true), XInputRoute::MenuOnly);
    }

    #[test]
    fn dualsense_only_leaves_xinput_off() {
        assert_eq!(XInputRoute::for_poll(true, true, true), XInputRoute::Off);
    }

    #[test]
    fn no_mnk_bindings_leaves_xinput_in_gameplay() {
        assert_eq!(XInputRoute::for_poll(false, false, false), XInputRoute::Gameplay);
    }
}
