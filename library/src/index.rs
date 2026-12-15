//! Single-writer session index. A miss always denies; a JWT never populates this map.
//! Shared-database deployments with multiple writers must use SESSION_MODE=database.
use super::*;
use std::sync::RwLock;

#[derive(Default)]
pub struct Index(RwLock<HashMap<Uuid, (Uuid, i64)>>);

impl Index {
    pub async fn load(
        pool: Option<&PgPool>,
        cql: Option<&scylla::Store>,
        s: &Settings,
        demo: bool,
    ) -> std::result::Result<Option<Self>, String> {
        match s.get("SESSION_MODE").map(String::as_str).unwrap_or("local") {
            "database" => return Ok(None),
            "local" => {}
            _ => return Err("SESSION_MODE must be local or database".into()),
        }
        let mut map = HashMap::new();
        if let Some(db) = cql {
            let time = now();
            db.scan(|user, account| {
                if account.ban.is_none() {
                    for (sid, token) in account.sessions {
                        if token.expires > time {
                            map.insert(sid, (user, token.expires));
                        }
                    }
                }
            })
            .await
            .map_err(|_| "ScyllaDB session bootstrap failed")?;
        } else if !demo {
            let pool = pool.ok_or("PostgreSQL unavailable")?;
            let mut rows=sqlx::query_as::<_,(Uuid,Uuid,i64)>(
                "SELECT j.session_id,j.user_id,(extract(epoch from j.expired_date_time)*1000)::bigint
                 FROM jwt_token j JOIN app_user u ON u.id=j.user_id
                 WHERE j.session_id IS NOT NULL AND j.expired_date_time>now() AT TIME ZONE 'UTC'
                 AND NOT EXISTS (SELECT 1 FROM banned_users b WHERE b.user_id=j.user_id)")
                .fetch(pool);
            use futures_util::TryStreamExt;
            while let Some((id, user, until)) = rows
                .try_next()
                .await
                .map_err(|_| "Session startup query failed")?
            {
                map.insert(id, (user, until));
            }
        }
        Ok(Some(Self(RwLock::new(map))))
    }
    pub fn expire(&self) -> Result<u64> {
        let mut map = self.0.write().map_err(|_| Error::Storage)?;
        let n = map.len();
        let time = now();
        map.retain(|_, (_, until)| *until > time || *until == 0);
        Ok((n - map.len()) as u64)
    }
    pub fn active(&self, user: Uuid, id: Uuid) -> Result<bool> {
        Ok(self
            .0
            .read()
            .map_err(|_| Error::Storage)?
            .get(&id)
            .is_some_and(|(owner, expiry)| *owner == user && *expiry > now()))
    }
    pub fn reserve(&self, s: &Session) -> Result<()> {
        self.0
            .write()
            .map_err(|_| Error::Storage)?
            .insert(s.session_id, (s.user_id, 0));
        Ok(())
    }
    pub fn commit(&self, id: Uuid, until: i64) -> Result<()> {
        // A concurrent revoke may have removed the reservation after the database commit.
        if let Some(entry) = self.0.write().map_err(|_| Error::Storage)?.get_mut(&id) {
            entry.1 = until
        }
        Ok(())
    }
    pub fn remove(&self, ids: &[Uuid]) -> Result<()> {
        let mut map = self.0.write().map_err(|_| Error::Storage)?;
        for id in ids {
            map.remove(id);
        }
        Ok(())
    }
}
impl EasyAuth {
    pub(crate) fn forget(&self, ids: &[Uuid]) -> Result<()> {
        if let Some(index) = &self.0.index {
            index.remove(ids)?;
        }
        Ok(())
    }
}
