//! Android DSU (Dynamic System Updates) UI state transitions.

use super::*;

/// Pending destructive confirmation expanded on [`Screen::Dsu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsuAsk {
    WipeUserdata,
    Resize,
    Remove,
}

/// Active background `userdata_gsi` resize job shown on [`Screen::Dsu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsuResizeJob {
    pub target_bytes: u64,
    pub done: u64,
    pub total: u64,
}

impl App {
    /// Store a freshly read DSU overview, keeping the selected slot valid when
    /// it still exists and falling back to the active or first slot otherwise.
    pub fn set_dsu(&mut self, overview: Result<DsuOverview, String>) {
        if let Ok(ref ov) = overview {
            let still_there = self.state.dsu_slot.as_deref().is_some_and(|name| ov.slots.iter().any(|s| s.name == name));
            if !still_there {
                self.state.dsu_slot = ov
                    .slots
                    .iter()
                    .find(|s| s.active)
                    .or_else(|| ov.slots.first())
                    .map(|s| s.name.clone());
                self.state.dsu_mode = None;
                self.state.dsu_ask = None;
                self.state.dsu_resize_pick = None;
                self.state.confirm = 0.0;
            }
        }
        self.state.dsu = Some(overview);
        if matches!(self.screen(), Screen::Home | Screen::Dsu) || self.split_active() {
            self.refresh();
        }
    }

    /// Apply the outcome of a DSU operation, clearing pending selection/confirm
    /// state and displaying a toast.
    pub fn dsu_applied(&mut self, overview: Result<DsuOverview, String>, toast: &str, now: u64) {
        self.state.dsu_mode = None;
        self.state.dsu_ask = None;
        self.state.dsu_resize_pick = None;
        self.state.confirm = 0.0;
        self.set_dsu(overview);
        self.say(toast, now);
    }

    /// Update allocation progress of an active `userdata_gsi` resize job.
    pub fn dsu_resize_progress(&mut self, done: u64, total: u64) {
        let Some(job) = self.state.dsu_resize_job.as_mut() else { return };
        job.done = done;
        job.total = total;
        if self.screen() == Screen::Dsu {
            self.refresh();
        }
    }

    /// Complete the active `userdata_gsi` resize job, refresh DSU overview,
    /// wake the panel, and report success or failure.
    pub fn dsu_resize_ended(
        &mut self,
        overview: Result<DsuOverview, String>,
        outcome: Result<(), String>,
        now: u64,
    ) {
        self.state.dsu_resize_job = None;
        self.state.dsu_ask = None;
        self.state.dsu_resize_pick = None;
        self.state.confirm = 0.0;
        self.set_dsu(overview);
        match outcome {
            Ok(()) => self.say(fmt::dsu_resized(self.state.lang), now),
            Err(why) => self.say(&why, now),
        }
        self.wake(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::*;
    use skyward_dsu::{DsuPartition, DsuSlot, DsuStatus};

    fn sample_overview(data_accessible: bool) -> DsuOverview {
        DsuOverview {
            active_slot: Some("dsu".into()),
            slots: vec![
                DsuSlot {
                    name: "dsu".into(),
                    active: true,
                    status: DsuStatus::EnabledOneShot,
                    install_dir: Some("/data/gsi/dsu".into()),
                    partitions: vec![
                        DsuPartition { name: "system_gsi".into(), bytes: 4 << 30 },
                        DsuPartition { name: "userdata_gsi".into(), bytes: 8 << 30 },
                    ],
                    total_bytes: 12 << 30,
                    userdata_bytes: 8 << 30,
                    data_free_bytes: data_accessible.then_some(40 << 30),
                    has_userdata: true,
                    data_accessible,
                },
                DsuSlot {
                    name: "beta".into(),
                    active: false,
                    status: DsuStatus::Disabled,
                    install_dir: Some("/data/gsi/beta".into()),
                    partitions: vec![DsuPartition { name: "system_gsi".into(), bytes: 3 << 30 }],
                    total_bytes: 3 << 30,
                    userdata_bytes: 0,
                    data_free_bytes: data_accessible.then_some(40 << 30),
                    has_userdata: false,
                    data_accessible,
                },
            ],
        }
    }

    #[test]
    fn opens_dsu_page_switches_slot_and_mode() {
        let (f, i) = (fonts(), info());
        let mut app = App::new(Screen::Home, W, H, PPD);
        assert_eq!(tap(&mut app, &f, &i, Action::Open(Screen::Dsu)), vec![Effect::ReadDsu]);
        assert_eq!(app.screen(), Screen::Dsu);
        app.set_dsu(Ok(sample_overview(true)));
        assert_eq!(app.state.dsu_slot.as_deref(), Some("dsu"));

        // Selecting the same mode produces no confirm track.
        tap(&mut app, &f, &i, Action::PickDsuMode(DsuBootMode::OneShot));
        assert!(app.frame(&f, &i).hits.iter().all(|h| !matches!(h.action, Action::Confirm(Confirm::DsuApplyMode))));

        // Picking sticky mode reveals the swipe confirm track.
        tap(&mut app, &f, &i, Action::PickDsuMode(DsuBootMode::Sticky));
        assert_eq!(
            swipe(&mut app, &f, &i, Confirm::DsuApplyMode),
            vec![Effect::DsuApplyMode { slot: "dsu".into(), mode: DsuBootMode::Sticky }]
        );

        // Switching slot resets pending mode pick.
        tap(&mut app, &f, &i, Action::PickDsuSlot(1));
        assert_eq!(app.state.dsu_slot.as_deref(), Some("beta"));
        assert_eq!(app.state.dsu_mode, None);
    }

    #[test]
    fn wipe_userdata_opens_decrypt_when_locked_and_confirms_when_open() {
        let (f, i) = (fonts(), info());
        let mut app = App::new(Screen::Dsu, W, H, PPD);
        app.set_dsu(Ok(sample_overview(false)));
        tap(&mut app, &f, &i, Action::AskDsuWipeUserdata);
        assert_eq!(app.screen(), Screen::Decrypt);

        let mut app = App::new(Screen::Dsu, W, H, PPD);
        app.set_dsu(Ok(sample_overview(true)));
        tap(&mut app, &f, &i, Action::AskDsuWipeUserdata);
        assert_eq!(swipe(&mut app, &f, &i, Confirm::DsuWipeUserdata), vec![Effect::DsuWipeUserdata("dsu".into())]);
    }

    #[test]
    fn resize_userdata_checks_decrypt_and_confirms_preset() {
        let (f, i) = (fonts(), info());
        let mut app = App::new(Screen::Dsu, W, H, PPD);
        app.set_dsu(Ok(sample_overview(false)));
        tap(&mut app, &f, &i, Action::AskDsuResize);
        assert_eq!(app.screen(), Screen::Decrypt);

        let mut app = App::new(Screen::Dsu, W, H, PPD);
        app.set_dsu(Ok(sample_overview(true)));
        tap(&mut app, &f, &i, Action::AskDsuResize);
        // Same size as current hides confirm track.
        tap(&mut app, &f, &i, Action::PickDsuResize(8 << 30));
        assert!(app.frame(&f, &i).hits.iter().all(|h| !matches!(h.action, Action::Confirm(Confirm::DsuResizeUserdata))));
        // Picking a larger preset within free space reveals confirm track.
        tap(&mut app, &f, &i, Action::PickDsuResize(32 << 30));
        assert_eq!(
            swipe(&mut app, &f, &i, Confirm::DsuResizeUserdata),
            vec![Effect::DsuResizeUserdata { slot: "dsu".into(), bytes: 32 << 30 }]
        );
        assert!(app.state.dsu_resize_job.is_some());
    }

    #[test]
    fn remove_uses_mark_wipe_when_locked_and_delete_when_open() {
        let (f, i) = (fonts(), info());
        let mut app = App::new(Screen::Dsu, W, H, PPD);
        app.set_dsu(Ok(sample_overview(false)));
        tap(&mut app, &f, &i, Action::AskDsuRemove);
        assert_eq!(swipe(&mut app, &f, &i, Confirm::DsuMarkWipe), vec![Effect::DsuMarkWipe("dsu".into())]);

        let mut app = App::new(Screen::Dsu, W, H, PPD);
        app.set_dsu(Ok(sample_overview(true)));
        tap(&mut app, &f, &i, Action::AskDsuRemove);
        assert_eq!(swipe(&mut app, &f, &i, Confirm::DsuDeleteNow), vec![Effect::DsuDeleteSlot("dsu".into())]);
    }

    #[test]
    fn search_finds_dsu_page() {
        let found = search::find("dsu", Lang::Hans);
        assert!(found.iter().any(|e| e.screen == Screen::Dsu));
    }
}
