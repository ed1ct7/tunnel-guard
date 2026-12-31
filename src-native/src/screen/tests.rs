use super::*;
use crate::view::{Indicator, Managed, Server};

fn managed() -> Connection {
    let server = Server {
        id: "x".into(),
        name: "Север".into(),
    };
    Connection {
        indicator: Indicator::Off,
        adapter_up: false,
        guard: "Защита выключена".into(),
        warning: None,
        parameters: "TUN".into(),
        managed: Some(Managed {
            running: false,
            trusted: true,
            installed: true,
            active: None,
            last_error: None,
            invalid: 0,
            selected: Some(server.clone()),
            servers: vec![server],
        }),
    }
}
fn loaded(data: Connection) -> Screen {
    let mut screen = Screen::default();
    screen.complete(Ok(Report::Connection(data)));
    screen
}

#[test]
fn external_never_dispatches_managed_jobs() {
    let mut data = managed();
    let node = data.managed.take().unwrap().selected.unwrap();
    let mut s = loaded(data.clone());
    for id in [TOGGLE, SERVERS, CONFIRM] {
        assert!(s.form("").unwrap().row(id).is_none());
        assert_eq!(s.invoke(id), Effect::None);
        assert!(s.busy.is_none());
    }
    for job in [Job::Start(node.clone()), Job::Stop, Job::Select(node)] {
        assert!(data.validate(&job).is_err());
    }
}

#[test]
fn safeguards_match_the_visible_reason() {
    for case in 0..5 {
        let mut d = managed();
        let core = d.managed.as_mut().unwrap();
        match case {
            0 => core.installed = false,
            1 => core.invalid = 1,
            2 => core.servers.clear(),
            3 => core.selected = None,
            _ => core.trusted = false,
        }
        let reason = core.disabled_reason().unwrap();
        let mut s = loaded(d);
        let form = s.form("").unwrap();
        let toggle = form.row(TOGGLE).unwrap();
        assert!(!toggle.enabled);
        assert_eq!(toggle.description, reason);
        assert_eq!(s.invoke(TOGGLE), Effect::None);
        assert_eq!(s.page, Page::Home);
    }
}

#[test]
fn explicit_confirmation_busy_and_retry() {
    let mut s = loaded(managed());
    assert_eq!(s.invoke(TOGGLE), Effect::None);
    assert_eq!(s.form("").unwrap().focus(), Some(BACK));
    assert_eq!(s.escape(), Effect::None);
    assert_eq!(s.form("").unwrap().focus(), Some(TOGGLE));
    s.invoke(TOGGLE);
    let Effect::Run(job) = s.invoke(CONFIRM) else {
        panic!()
    };
    assert!(matches!(job, Job::Start(_)));
    assert!(s.form("").unwrap().rows().iter().all(|r| !r.enabled));
    for id in [CONFIRM, REFRESH, TOGGLE, BACK] {
        assert_eq!(s.invoke(id), Effect::None);
    }
    s.complete(Err("Запрос администратора отменён.".into()));
    assert_eq!(s.form("").unwrap().focus(), Some(REFRESH));
    assert!(s
        .form("")
        .unwrap()
        .row(REFRESH)
        .unwrap()
        .description
        .contains("отменён"));
    assert_eq!(s.invoke(REFRESH), Effect::Run(Job::Refresh));
    s.complete(Ok(Report::Connection(managed())));
    assert!(s.error.is_none());
}

#[test]
fn stale_start_and_stale_stop_are_rejected() {
    let mut d = managed();
    let selected = d.managed.as_ref().unwrap().selected.clone().unwrap();
    let job = Job::Start(selected);
    assert!(d.validate(&job).is_ok());
    assert!(d.validate(&Job::Stop).is_err());
    d.managed.as_mut().unwrap().selected.as_mut().unwrap().name = "Другой".into();
    assert!(d.validate(&job).is_err());
    d.managed.as_mut().unwrap().running = true;
    assert!(d.validate(&Job::Stop).is_ok());
    assert_eq!(d.title(), "Ядро работает без туннеля");
    let mut s = loaded(d);
    s.invoke(TOGGLE);
    assert_eq!(s.page, Page::Confirm(Job::Stop));
    assert_eq!(s.form("").unwrap().focus(), Some(BACK));
}

#[test]
fn empty_and_failed_reports_retain_navigation() {
    let mut s = loaded(managed());
    assert_eq!(s.invoke(ROUTES), Effect::Run(Job::Routes));
    s.complete(Ok(Report::Details(vec![])));
    assert_eq!(
        s.form("").unwrap().row(REFRESH).unwrap().description,
        "Нет записей."
    );
    s.invoke(REFRESH);
    s.complete(Err("Нет доступа".into()));
    assert_eq!(s.page, Page::Details(Job::Routes));
    assert_eq!(s.form("").unwrap().focus(), Some(REFRESH));
    s.escape();
    assert_eq!(s.form("").unwrap().focus(), Some(ROUTES));
}
