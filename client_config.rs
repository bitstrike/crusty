// TUI-only configuration (layout, colors, icons)
// This module is imported only by `client.rs` so server builds won't see these symbols.

// Pane layout dimensions
pub const TUI_INPUT_HEIGHT: u16 = 3;
pub const TUI_STATUS_HEIGHT: u16 = 1;

// Optional roster pane (not yet rendered by default)
pub const TUI_SHOW_ROSTER: bool = true;
pub const TUI_ROSTER_WIDTH: u16 = 24; // columns when enabled

// Titles and labels (with UTF-8 icons)
pub const ICON_CHAT: &str = "💬";
pub const ICON_ROSTER: &str = "👥";
pub const ICON_INPUT: &str = "⌨️";
pub const ICON_STATUS: &str = "🛰️";
pub const ICON_CERT_OK: &str = "🔒 Cert";
pub const ICON_CERT_SELF: &str = "⚠️ SS cert";

pub const TUI_TITLE_CHAT: &str = "Chat"; // final title will be formatted with icon in client
pub const TUI_TITLE_ROSTER: &str = "Roster";
pub const TUI_TITLE_INPUT: &str = "Type message (↑↓ scroll, Ctrl+Q quit)";

// Cyberpunk color palette (as RGB tuples)
pub const TUI_COLOR_STATUS: (u8, u8, u8) = (0, 255, 255);      // neon cyan
pub const TUI_COLOR_BORDER: (u8, u8, u8) = (255, 0, 255);       // neon magenta
pub const TUI_COLOR_CHAT_TITLE: (u8, u8, u8) = (255, 255, 0);   // neon yellow
pub const TUI_COLOR_INPUT_TITLE: (u8, u8, u8) = (0, 255, 180);  // teal neon
pub const TUI_COLOR_TEXT: (u8, u8, u8) = (200, 200, 255);       // soft neon

// Server message colors
pub const TUI_COLOR_SERVER_INFO: (u8, u8, u8) = (255, 255, 128); // warm yellow
pub const TUI_COLOR_SERVER_ERROR: (u8, u8, u8) = (255, 96, 96);  // neon red

// Max scroll-back for chat pane (alias of shared constant if desired)
// Keep in client local scope so the server does not pull it in
// Set a default; client uses shared MAX_CHAT_HISTORY_LINES for real bound
pub const TUI_MAX_SCROLLBACK: usize = 1024;


