use super::{
    LatestMinedBlock, MiningDashboard, MiningProgress, dashboard_lines, write_dashboard_frame,
};

fn populated_dashboard() -> MiningDashboard {
    MiningDashboard {
        blocks: 3,
        subsidy: 300_000_000,
        recent: (40..43)
            .rev()
            .map(|height| format!("2026-12-04 12:34:56 UTC  {height:>12}  1000  2"))
            .collect(),
        progress: MiningProgress {
            phase: "MINING".into(),
            height: 43,
            workers: 4,
            hashes: 12_345,
            hash_rate: 1_234.5,
            elapsed_secs: 10.0,
            template_ms: 2.5,
            operations: 2,
            weight: 1_000,
            target: 0x1f00ffff,
            stale_templates: 1,
        },
        latest: Some(LatestMinedBlock {
            height: 42,
            created_at: "2026-12-04 12:34:56 UTC".into(),
            nonce: u64::MAX,
            hash: "ab".repeat(32),
            subsidy: 100_000_000,
            state_burn: 100,
        }),
    }
}

// A small terminal model exercises scrolling, delayed autowrap and clamped CUP
// coordinates independently of the frame's chosen drawing order.
struct Screen {
    cells: Vec<Vec<u8>>,
    row: usize,
    column: usize,
    autowrap: bool,
    pending_wrap: bool,
    scrolls: usize,
}

impl Screen {
    fn new(columns: usize, rows: usize) -> Self {
        Self {
            cells: vec![vec![b' '; columns]; rows],
            row: rows - 1,
            column: 0,
            autowrap: true,
            pending_wrap: false,
            scrolls: 0,
        }
    }

    fn resize(&mut self, columns: usize, rows: usize) {
        self.cells.resize(rows, vec![b' '; columns]);
        for row in &mut self.cells {
            row.resize(columns, b' ');
        }
        self.row = self.row.min(rows - 1);
        self.column = self.column.min(columns - 1);
        self.pending_wrap = false;
    }

    fn line_feed(&mut self) {
        self.row += 1;
        if self.row == self.cells.len() {
            self.cells.remove(0);
            self.cells.push(vec![b' '; self.cells[0].len()]);
            self.row -= 1;
            self.scrolls += 1;
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'\x1b' => {
                    assert_eq!(bytes.get(index + 1), Some(&b'['));
                    let start = index + 2;
                    let end = start
                        + bytes[start..]
                            .iter()
                            .position(|byte| (0x40..=0x7e).contains(byte))
                            .expect("unterminated CSI sequence");
                    let parameters = std::str::from_utf8(&bytes[start..end]).unwrap();
                    match bytes[end] {
                        b'H' => {
                            let mut values = parameters.split(';');
                            self.row = values
                                .next()
                                .unwrap_or("")
                                .parse::<usize>()
                                .unwrap_or(1)
                                .saturating_sub(1)
                                .min(self.cells.len() - 1);
                            self.column = values
                                .next()
                                .unwrap_or("")
                                .parse::<usize>()
                                .unwrap_or(1)
                                .saturating_sub(1)
                                .min(self.cells[0].len() - 1);
                            self.pending_wrap = false;
                        }
                        b'K' => {
                            assert_eq!(parameters, "2");
                            self.cells[self.row].fill(b' ');
                        }
                        b'm' => {} // SGR changes appearance, not cursor position.
                        b'l' | b'h' => {
                            assert_eq!(parameters, "?7");
                            self.autowrap = bytes[end] == b'h';
                            self.pending_wrap = false;
                        }
                        other => panic!(
                            "unexpected terminal command: {parameters}{}",
                            char::from(other)
                        ),
                    }
                    index = end + 1;
                }
                b'\n' => {
                    self.line_feed();
                    index += 1;
                }
                b'\r' => {
                    self.column = 0;
                    self.pending_wrap = false;
                    index += 1;
                }
                byte => {
                    assert!((b' '..=b'~').contains(&byte), "unsafe display byte: {byte}");
                    if self.pending_wrap && self.autowrap {
                        self.column = 0;
                        self.line_feed();
                        self.pending_wrap = false;
                    }
                    self.cells[self.row][self.column] = byte;
                    if self.column + 1 < self.cells[0].len() {
                        self.column += 1;
                    } else {
                        self.pending_wrap = self.autowrap;
                    }
                    index += 1;
                }
            }
        }
    }

    fn assert_frame(&self, lines: &[String]) {
        assert_eq!(self.scrolls, 0, "dashboard scrolled the terminal");
        assert!(self.autowrap, "dashboard left terminal wrapping disabled");
        assert_eq!(self.column, 0);
        assert_eq!(self.row, lines.len().min(self.cells.len() - 1));
        for (actual, line) in self.cells.iter().zip(lines) {
            // With autowrap off, excess characters replace the rightmost cell.
            let mut expected = vec![b' '; actual.len()];
            for (column, byte) in line.bytes().enumerate() {
                let column = column.min(expected.len() - 1);
                expected[column] = byte;
            }
            assert_eq!(actual, &expected, "visible row differs for {line:?}");
        }
    }
}

fn frame(lines: &[String], color: bool) -> Vec<u8> {
    let mut output = Vec::new();
    write_dashboard_frame(&mut output, lines, color).unwrap();
    assert!(!output.contains(&b'\n') && !output.contains(&b'\r'));
    output
}

#[test]
fn dashboard_sections_stay_in_place_as_blocks_and_activity_arrive() {
    let starting = dashboard_lines(&MiningDashboard::default(), &[]);
    let populated = dashboard_lines(&populated_dashboard(), &["peer synchronized".into()]);
    assert_eq!(starting.len(), 22);
    assert_eq!(populated.len(), starting.len());
    for row in [0, 1, 2, 8, 13, 14, 18, 21] {
        assert_eq!(starting[row], populated[row]);
    }
    assert!(starting[3].contains("STARTING"));
    assert!(populated[3].contains("MINING"));
    assert!(starting[9].contains("Waiting for first local block"));
    assert!(populated[9].contains("Last block #42"));
    assert!(populated[12].contains("Session blocks 3"));
    assert!(populated[15].contains("42"));
    assert!(populated[19].contains("peer synchronized"));
}

#[test]
fn dashboard_never_scrolls_small_terminals_or_after_resize() {
    let starting = dashboard_lines(&MiningDashboard::default(), &[]);
    let populated = dashboard_lines(&populated_dashboard(), &["peer synchronized".into()]);
    for color in [false, true] {
        for (columns, rows) in [(80, 24), (40, 12), (10, 4)] {
            let mut screen = Screen::new(columns, rows);
            for lines in [&starting, &populated, &starting] {
                screen.feed(&frame(lines, color));
                screen.assert_frame(lines);
            }
        }
        let mut screen = Screen::new(80, 24);
        for (columns, rows) in [(80, 24), (40, 12), (10, 4), (120, 40)] {
            screen.resize(columns, rows);
            screen.feed(&frame(&populated, color));
            screen.assert_frame(&populated);
        }
    }
}

#[test]
fn dashboard_activity_cannot_inject_terminal_controls_or_overflow_rows() {
    let logs = [
        "hostile\n\r\x1b[2J\t\u{7}peer 界🙂".into(),
        "long activity ".repeat(100),
    ];
    let lines = dashboard_lines(&populated_dashboard(), &logs);
    assert_eq!(lines.len(), 22);
    assert!(lines.iter().all(|line| line.len() <= 78));
    assert!(
        lines
            .iter()
            .all(|line| line.bytes().all(|byte| (b' '..=b'~').contains(&byte)))
    );
    assert!(lines[19].contains("hostile"));
    assert!(lines[19].contains("peer"));
    assert!(lines[20].ends_with("..."));
    let mut screen = Screen::new(80, 24);
    screen.feed(&frame(&lines, true));
    screen.assert_frame(&lines);
}
