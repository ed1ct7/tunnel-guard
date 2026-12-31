//! UI boundary shared verbatim with the offline window probe. No I/O or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Managed {
    pub running: bool,
    pub installed: bool,
    pub trusted: bool,
    pub active: Option<String>,
    pub selected: Option<Server>,
    pub servers: Vec<Server>,
    pub invalid: usize,
    pub last_error: Option<String>,
}

impl Managed {
    pub fn disabled_reason(&self) -> Option<&'static str> {
        if !self.running {
            if !self.installed {
                return Some("Подготовьте Mihomo в разделе «Подключение» основного клиента.");
            }
            if self.invalid > 0 {
                return Some("Исправьте неверные записи в подписках перед запуском.");
            }
            if self.servers.is_empty() {
                return Some("Добавьте сервер в разделе «Профили и VPN» основного клиента.");
            }
            if self.selected.is_none() {
                return Some("Сначала выберите доступный сервер.");
            }
        }
        if !self.trusted {
            return Some("Для управления VPN нужна установка в Program Files.");
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indicator {
    Off,
    On,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub indicator: Indicator,
    pub adapter_up: bool,
    pub guard: String,
    pub warning: Option<String>,
    pub parameters: String,
    pub managed: Option<Managed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    Refresh,
    Start(Server),
    Stop,
    Select(Server),
    Diagnose,
    Traffic,
    Routes,
}

#[derive(Debug)]
pub enum Report {
    Connection(Connection),
    /// Label, wrapped description and read-only value.
    Details(Vec<(String, String, String)>),
}

impl Connection {
    /// Never infer a connected VPN from a listening port alone.
    pub fn title(&self) -> &'static str {
        match (&self.managed, self.adapter_up) {
            (None, true) => "Внешний туннель активен",
            (None, false) => "Внешний туннель не активен",
            (Some(core), true) if core.running => "Туннель активен",
            (Some(core), false) if core.running => "Ядро работает без туннеля",
            (Some(_), true) => "Туннель активен, ядро недоступно",
            (Some(_), false) => "Нет подключения",
        }
    }

    pub fn validate(&self, job: &Job) -> Result<(), String> {
        let changed = "Состояние изменилось. Обновите подключение.";
        match job {
            Job::Start(_) | Job::Stop | Job::Select(_) => {
                let core = self.managed.as_ref().ok_or("VPN управляет v2rayN.")?;
                match job {
                    Job::Select(server) if !core.running && core.servers.contains(server) => Ok(()),
                    Job::Start(server)
                        if !core.running
                            && core.selected.as_ref() == Some(server)
                            && core.servers.contains(server) =>
                    {
                        core.disabled_reason().map_or(Ok(()), |s| Err(s.into()))
                    }
                    Job::Stop if core.running => {
                        core.disabled_reason().map_or(Ok(()), |s| Err(s.into()))
                    }
                    _ => Err(changed.into()),
                }
            }
            _ => Ok(()),
        }
    }
}
