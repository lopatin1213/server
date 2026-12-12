use chrono::TimeZone;
use uuid::Uuid;

use super::core::AppState;

impl AppState {
    // ---- Группы ----

    /// Проверяет формат username группы: латиница, цифры, подчёркивание, 3-32 символа.
    pub fn is_valid_group_username(username: &str) -> bool {
        let len = username.chars().count();
        (3..=32).contains(&len)
            && username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    /// Создаёт группу. Первый аргумент — username-ссылка (идентификатор),
    /// второй — отображаемое название.
    pub async fn create_group(
        &self,
        username: &str,
        display_name: &str,
        creator_id: &str,
    ) -> Result<(), String> {
        if !Self::is_valid_group_username(username) {
            return Err("username группы: 3-32 символа, только латиница, цифры и _".to_string());
        }

        let group_id = Uuid::new_v4().to_string();
        let mut client = self.db.get().await.map_err(|e| e.to_string())?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("Ошибка старта транзакции: {}", e))?;

        let taken = tx
            .query_opt(
                "SELECT 1 FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)",
                &[&username],
            )
            .await
            .map_err(|e| e.to_string())?;

        if taken.is_some() {
            return Err("Такой username группы уже занят".to_string());
        }

        tx.execute(
            "INSERT INTO groups (id, name, username, creator_id) VALUES ($1, $2, $3, $4)",
            &[&group_id, &display_name, &username, &creator_id],
        )
        .await
        .map_err(|e| format!("Ошибка создания группы: {}", e))?;

        tx.execute(
            "INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&group_id, &creator_id],
        )
        .await
        .map_err(|e| format!("Ошибка добавления создателя в группу: {}", e))?;

        tx.commit()
            .await
            .map_err(|e| format!("Ошибка коммита транзакции: {}", e))?;
        Ok(())
    }

    pub async fn join_group(&self, group_name: &str, user_id: &str) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT id FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)", &[&group_name])
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let group_id: String = row.get(0);
            client.execute(
                "INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING",
                &[&group_id, &user_id],
            ).await.map_err(|e| format!("Ошибка присоединения к группе: {}", e))?;
            Ok(())
        } else {
            Err("Группа не найдена".to_string())
        }
    }

    pub async fn leave_group(&self, group_name: &str, user_id: &str) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT id FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)", &[&group_name])
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let group_id: String = row.get(0);
            client
                .execute(
                    "DELETE FROM group_members WHERE group_id = $1 AND user_id = $2",
                    &[&group_id, &user_id],
                )
                .await
                .map_err(|e| format!("Ошибка выхода из группы: {}", e))?;
            Ok(())
        } else {
            Err("Группа не найдена".to_string())
        }
    }

    /// Полное удаление группы (только владелец).
    pub async fn delete_group(&self, group_name: &str, user_id: &str) -> Result<bool, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT creator_id FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)",
                &[&group_name],
            )
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let creator_id: String = row.get(0);
            if creator_id != user_id {
                return Ok(false); // Не владелец
            }
            client
                .execute("DELETE FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)", &[&group_name])
                .await
                .map_err(|e| format!("Ошибка удаления группы: {}", e))?;
            Ok(true)
        } else {
            Err("Группа не найдена".to_string())
        }
    }

    pub async fn get_group_members(&self, group_name: &str) -> Result<Vec<String>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client.query(
            "SELECT gm.user_id FROM group_members gm JOIN groups g ON gm.group_id = g.id WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1))",
            &[&group_name],
        ).await.map_err(|e| format!("Ошибка выполнения: {}", e))?;

        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    /// Возвращает (группа, отправитель, роль пользователя в группе), если сообщение есть.
    /// Роль пустая, если пользователь не состоит в группе.
    pub async fn lookup_group_message_for(
        &self,
        msg_id: i64,
        user_id: &str,
    ) -> Result<Option<(String, String, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT g.name, gm.sender_id, COALESCE(gmem.role, '') \
                 FROM group_messages gm \
                 JOIN groups g ON gm.group_id = g.id \
                 LEFT JOIN group_members gmem ON gmem.group_id = gm.group_id AND gmem.user_id = $2 \
                 WHERE gm.id = $1",
                &[&msg_id, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(row_opt.map(|r| (r.get(0), r.get(1), r.get(2))))
    }

    /// Права пользователя на действие в группе.
    ///
    /// Персональная запись (`type = user_id`) главнее ролевой (`type = 'user'`):
    /// если она есть, ролевая не применяется. Отсюда же работает отзыв права:
    /// у роли `user` есть `write_message` по умолчанию, а персональная запись
    /// без него этот доступ человеку забирает.
    pub async fn group_has_permission(
        &self,
        group_name: &str,
        user_id: &str,
        permission: &str,
    ) -> Result<bool, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;

        let role_row = client
            .query_opt(
                "SELECT gm.role FROM group_members gm \
                 JOIN groups g ON gm.group_id = g.id \
                 WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) \
                   AND gm.user_id = $2",
                &[&group_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;

        let role = role_row.map(|r| r.get::<_, String>(0));

        // Создатель получает все права независимо от group_members.role.
        let creator = client
            .query_opt(
                "SELECT 1 FROM groups g \
                 WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) \
                   AND g.creator_id = $2",
                &[&group_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        if creator.is_some() || role.as_deref() == Some("owner") {
            return Ok(true);
        }

        let row_opt = client
            .query_opt(
                "SELECT permissions FROM group_permissions gp \
                 JOIN groups g ON gp.group_id = g.id \
                 WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) AND gp.type = $2",
                &[&group_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;

        let perms: Option<Vec<String>> =
            row_opt.map(|r| r.get::<_, Vec<String>>(0)).or_else(|| None);
        if let Some(list) = perms {
            return Ok(list.iter().any(|p| p == permission));
        }

        // Персональной записи нет — работает базовый набор роли.
        // Отдельных базовых прав у администрации нет: база у всех
        // одна, как у обычного участника. Всё сверх неё выдаётся
        // персонально.
        let role_key = "user";

        let row_role = client
            .query_opt(
                "SELECT permissions FROM group_permissions gp \
                 JOIN groups g ON gp.group_id = g.id \
                 WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) AND gp.type = $2",
                &[&group_name, &role_key],
            )
            .await
            .map_err(|e| e.to_string())?;

        let mut granted = row_role
            .map(|r| r.get::<_, Vec<String>>(0))
            .unwrap_or_else(|| {
                if role_key == "user" {
                    Self::default_user_permissions()
                } else {
                    Vec::new()
                }
            });

        // Писать в группу может любой участник, в том числе админ.
        if permission == "write_message" && !granted.iter().any(|p| p == "write_message") {
            return Ok(role.as_deref() == Some("admin"));
        }

        Ok(granted.iter().any(|p| p == permission))
    }

    /// Права по умолчанию для роли `user`.
    ///
    /// `write_message` неотчуждаемо от роли: его нельзя выдать роли,
    /// только забрать у конкретного человека персональной записью.
    pub fn default_user_permissions() -> Vec<String> {
        vec!["write_message".to_string()]
    }

    /// Выдаёт или отзывает право, не затрагивая остальные.
    ///
    /// `type` — `'user'` для роли либо `member_id` конкретного участника.
    /// Для роли `user` запрещено выдавать `delete` и `promote`.
    pub async fn set_group_permission(
        &self,
        group_name: &str,
        permission_type: &str,
        permission: &str,
        enabled: bool,
    ) -> Result<(), String> {
        if permission_type == "user" {
            // Роли `user` можно выдавать права через раздел «Разрешения»,
            // кроме админских: удалять сообщения и назначать админов
            // может только администрация.
            if enabled && (permission == "delete" || permission == "promote") {
                return Err(format!(
                    "Право {} выдаётся только администрации",
                    permission
                ));
            }
            // Базовое право писать у участника неотчуждаемо: забрать его
            // можно лишь персональной записью конкретного человека.
            if !enabled && permission == "write_message" {
                return Err("Право писать в группу есть у участника всегда; \
                     забрать его можно только у конкретного человека"
                    .to_string());
            }
        }

        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let group_row = client
            .query_opt("SELECT id FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)", &[&group_name])
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Группа не найдена".to_string())?;
        let group_id: String = group_row.get(0);

        let current: Vec<String> = client
            .query_opt(
                "SELECT permissions FROM group_permissions WHERE group_id = $1 AND type = $2",
                &[&group_id, &permission_type],
            )
            .await
            .map_err(|e| e.to_string())?
            .map(|r| r.get::<_, Vec<String>>(0))
            .unwrap_or_else(|| {
                if permission_type == "user" {
                    Self::default_user_permissions()
                } else {
                    Vec::new()
                }
            });

        let mut perms = current;
        let already = perms.iter().any(|p| p == permission);

        match (enabled, already) {
            (true, true) | (false, false) => return Ok(()),
            (true, false) => perms.push(permission.to_string()),
            (false, true) => perms.retain(|p| p != permission),
        }

        client
            .execute(
                "INSERT INTO group_permissions (group_id, type, permissions) VALUES ($1, $2, $3) \
                 ON CONFLICT (group_id, type) DO UPDATE SET permissions = EXCLUDED.permissions",
                &[&group_id, &permission_type, &perms],
            )
            .await
            .map_err(|e| format!("Ошибка сохранения прав: {}", e))?;

        Ok(())
    }

    /// Роль пользователя в группе: owner | admin | member | "" (не состоит).
    pub async fn group_role_of(&self, group_name: &str, user_id: &str) -> Result<String, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        // Создатель — владелец по определению, даже если в group_members
        // у него осталась старая роль (данные миграции бывают неполными).
        let creator_row = client
            .query_opt(
                "SELECT 1 FROM groups g WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) AND g.creator_id = $2",
                &[&group_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        if creator_row.is_some() {
            return Ok("owner".to_string());
        }

        let row_opt = client
            .query_opt(
                "SELECT gm.role FROM group_members gm JOIN groups g ON gm.group_id = g.id \
                 WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) AND gm.user_id = $2",
                &[&group_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(row_opt.map(|r| r.get::<_, String>(0)).unwrap_or_default())
    }

    /// Меняет роль участника. Владельца трогать нельзя.
    pub async fn set_group_role(
        &self,
        group_name: &str,
        user_id: &str,
        role: &str,
    ) -> Result<(), String> {
        if role != "admin" && role != "member" {
            return Err("Допустимые роли: admin, member".to_string());
        }
        let current = self.group_role_of(group_name, user_id).await?;
        if current.is_empty() {
            return Err("Пользователь не состоит в группе".to_string());
        }
        if current == "owner" {
            return Err("Нельзя изменить роль владельца группы".to_string());
        }
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE group_members SET role = $3 \
                 WHERE user_id = $2 AND group_id = (SELECT id FROM groups \
                 WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1))",
                &[&group_name, &user_id, &role],
            )
            .await
            .map_err(|e| format!("Ошибка смены роли: {}", e))?;
        Ok(())
    }

    /// Группы пользователя: (username, name, role).
    pub async fn get_user_groups(
        &self,
        user_id: &str,
    ) -> Result<Vec<(String, String, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT g.username, g.name, gm.role FROM groups g \
                 JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = $1 \
                 ORDER BY LOWER(g.username)",
                &[&user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let uname: String = r.get(0);
                let name: Option<String> = r.get(1);
                let role: String = r.get(2);
                (uname, name.unwrap_or_default(), role)
            })
            .collect())
    }

    /// Создатель ли пользователь группы. Владелец определяется по
    /// `groups.creator_id`, а не по `group_members.role`: старые записи
    /// остались с ролью `member`, но прав это отнимать не должно.
    pub async fn is_group_creator(&self, group_name: &str, username: &str) -> Result<bool, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row = client
            .query_opt(
                "SELECT 1 FROM groups g \
                 JOIN users u ON u.id = g.creator_id \
                 WHERE (LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1)) \
                   AND LOWER(u.username) = LOWER($2)",
                &[&group_name, &username],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(row.is_some())
    }

    /// Список участников с ролями: (username, role).
    pub async fn get_group_roles(&self, group_name: &str) -> Result<Vec<(String, String)>, String> {
        Ok(self
            .get_group_roles_with_id(group_name)
            .await?
            .into_iter()
            .map(|(username, _, role)| (username, role))
            .collect())
    }

    /// Список участников с ролями и идентификаторами:
    /// (username, user_id, role). Персональные права в
    /// `group_permissions.type` хранятся по user_id, поэтому для
    /// пакета состояния нужен именно он.
    pub async fn get_group_roles_with_id(
        &self,
        group_name: &str,
    ) -> Result<Vec<(String, String, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT gm.user_id, gm.role FROM group_members gm JOIN groups g ON gm.group_id = g.id \
                 WHERE LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1) \
                 ORDER BY gm.role, gm.joined_at",
                &[&group_name],
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let uid: String = r.get(0);
            let role: String = r.get(1);
            let username = self.resolve_username(&uid).await;
            out.push((username, uid, role));
        }
        Ok(out)
    }

    /// Все записи прав группы: (type, permissions).
    pub async fn get_group_permissions(
        &self,
        group_name: &str,
    ) -> Result<Vec<(String, Vec<String>)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT gp.type, gp.permissions FROM group_permissions gp \
                 JOIN groups g ON gp.group_id = g.id \
                 WHERE LOWER(g.username) = LOWER($1) OR LOWER(g.name) = LOWER($1) \
                 ORDER BY gp.type",
                &[&group_name],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }
    pub async fn delete_group_message(&self, msg_id: i64) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute("DELETE FROM group_messages WHERE id = $1", &[&msg_id])
            .await
            .map_err(|e| format!("Ошибка удаления группового сообщения: {}", e))?;
        Ok(())
    }

    /// Закрепляет сообщение в группе. Лимит — 5 на группу.
    pub async fn pin_group_message(&self, msg_id: i64, user_id: &str) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT g.username, gm.pinned_at FROM group_messages gm \
                 JOIN groups g ON gm.group_id = g.id WHERE gm.id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        let row = row_opt.ok_or_else(|| "Сообщение не найдено".to_string())?;

        let username: String = row.get(0);
        let already: Option<chrono::DateTime<chrono::Utc>> = row.get(1);
        if already.is_some() {
            return Ok(());
        }

        let member = client
            .query_opt(
                "SELECT 1 FROM group_members gm JOIN groups g ON gm.group_id = g.id \
                 WHERE LOWER(g.username) = LOWER($1) AND gm.user_id = $2",
                &[&username, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        if member.is_none() {
            return Err("Вы не состоите в этой группе".to_string());
        }

        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM group_messages gm JOIN groups g ON gm.group_id = g.id \
                 WHERE LOWER(g.username) = LOWER($1) AND gm.pinned_at IS NOT NULL",
                &[&username],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);

        if count >= 5 {
            return Err("В группе уже 5 закреплённых сообщений".to_string());
        }

        client
            .execute(
                "UPDATE group_messages SET pinned_at = NOW() WHERE id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| format!("Ошибка закрепления: {}", e))?;
        Ok(())
    }

    pub async fn unpin_group_message(&self, msg_id: i64) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE group_messages SET pinned_at = NULL WHERE id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| format!("Ошибка снятия закрепления: {}", e))?;
        Ok(())
    }

    pub async fn get_pinned_group(&self, group_username: &str) -> Result<Vec<i64>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT gm.id FROM group_messages gm JOIN groups g ON gm.group_id = g.id \
                 WHERE LOWER(g.username) = LOWER($1) AND gm.pinned_at IS NOT NULL \
                 ORDER BY gm.pinned_at",
                &[&group_username],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    /// Название группы для подписи в интерфейсе.
    pub async fn group_display_name(&self, group_name: &str) -> String {
        let Ok(client) = self.db.get().await else {
            return group_name.to_string();
        };
        let row = client
            .query_opt(
                "SELECT name FROM groups \
                 WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)",
                &[&group_name],
            )
            .await;
        match row {
            Ok(Some(r)) => {
                let name: Option<String> = r.get(0);
                name.filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| group_name.to_string())
            }
            _ => group_name.to_string(),
        }
    }

    /// Возвращает (username, название, описание, создатель) либо None.
    pub async fn get_group_profile(
        &self,
        group_username: &str,
    ) -> Result<Option<(String, String, Option<String>, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT username, name, description, creator_id FROM groups \
                 WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)",
                &[&group_username],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(row_opt.map(|r| (r.get(0), r.get(1), r.get(2), r.get(3))))
    }

    pub async fn set_group_description(
        &self,
        group_username: &str,
        description: &str,
    ) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE groups SET description = $2 WHERE LOWER(username) = LOWER($1)",
                &[&group_username, &description],
            )
            .await
            .map_err(|e| format!("Ошибка сохранения описания: {}", e))?;
        Ok(())
    }

    /// Меняет отображаемое название группы. Ссылка не трогается.
    pub async fn set_group_name(&self, group_username: &str, new_name: &str) -> Result<(), String> {
        let new_name = new_name.trim();
        if new_name.chars().count() < 2 || new_name.chars().count() > 64 {
            return Err("Название группы: от 2 до 64 символов".to_string());
        }
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let taken = client
            .query_opt(
                "SELECT 1 FROM groups WHERE LOWER(name) = LOWER($1) AND LOWER(username) <> LOWER($2)",
                &[&new_name, &group_username],
            )
            .await
            .map_err(|e| e.to_string())?;
        if taken.is_some() {
            return Err("Группа с таким названием уже есть".to_string());
        }
        let n = client
            .execute(
                "UPDATE groups SET name = $2 \
                 WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)",
                &[&group_username, &new_name],
            )
            .await
            .map_err(|e| format!("Ошибка сохранения названия: {}", e))?;
        if n == 0 {
            return Err("Группа не найдена".to_string());
        }
        Ok(())
    }

    /// Меняет короткую ссылку группы. Возвращает новую ссылку.
    pub async fn set_group_username(
        &self,
        old_username: &str,
        new_username: &str,
    ) -> Result<String, String> {
        let new_username = new_username.trim().trim_start_matches('#').to_lowercase();
        if !Self::is_valid_group_username(&new_username) {
            return Err("Ссылка группы: 3-32 символа, только латиница, цифры и _".to_string());
        }
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        if old_username.eq_ignore_ascii_case(&new_username) {
            return Ok(new_username);
        }
        let taken = client
            .query_opt(
                "SELECT 1 FROM groups WHERE LOWER(username) = LOWER($1)",
                &[&new_username],
            )
            .await
            .map_err(|e| e.to_string())?;
        if taken.is_some() {
            return Err("Такая ссылка уже занята".to_string());
        }
        let n = client
            .execute(
                "UPDATE groups SET username = $2 \
                 WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)",
                &[&old_username, &new_username],
            )
            .await
            .map_err(|e| format!("Ошибка сохранения ссылки: {}", e))?;
        if n == 0 {
            return Err("Группа не найдена".to_string());
        }
        Ok(new_username)
    }

    /// Виден ли список участников всем. По умолчанию — да.
    pub async fn group_members_visible(&self, group_username: &str) -> bool {
        let Ok(client) = self.db.get().await else {
            return true;
        };
        client
            .query_opt(
                "SELECT members_visible FROM groups WHERE LOWER(username) = LOWER($1)",
                &[&group_username],
            )
            .await
            .ok()
            .flatten()
            .map(|r| r.get::<_, bool>(0))
            .unwrap_or(true)
    }

    /// Включает или выключает видимость списка участников для всех.
    pub async fn set_group_members_visible(
        &self,
        group_username: &str,
        visible: bool,
    ) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE groups SET members_visible = $2 WHERE LOWER(username) = LOWER($1)",
                &[&group_username, &visible],
            )
            .await
            .map_err(|e| format!("Ошибка сохранения настройки: {}", e))?;
        Ok(())
    }

    pub async fn group_message_exists(&self, msg_id: i64) -> Result<bool, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT 1 FROM group_messages WHERE id = $1", &[&msg_id])
            .await
            .map_err(|e| e.to_string())?;
        Ok(row_opt.is_some())
    }

    pub async fn store_group_message(
        &self,
        group_name: &str,
        sender_id: &str,
        content: &str,
        timestamp: i64,
        reply_to_id: Option<i64>,
    ) -> Result<i64, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT id FROM groups WHERE LOWER(username) = LOWER($1) OR LOWER(name) = LOWER($1)", &[&group_name])
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let group_id: String = row.get(0);
            let dt = chrono::Utc.timestamp_millis_opt(timestamp).unwrap();

            let inserted = client.query_one(
                "INSERT INTO group_messages (group_id, sender_id, content, sent_at, reply_to_id) \
                 VALUES ($1, $2, $3, $4, $5) RETURNING id",
                &[&group_id, &sender_id, &content, &dt, &reply_to_id],
            ).await.map_err(|e| format!("Ошибка сохранения группового сообщения: {}", e))?;

            Ok(inserted.get(0))
        } else {
            Err("Группа не найдена".to_string())
        }
    }

    pub async fn get_recent_groups(
        &self,
        user_id: &str,
        per_chat: i64,
    ) -> Result<
        Vec<(
            i64,
            String,
            String,
            String,
            i64,
            Option<i64>,
            bool,
            bool,
            bool,
        )>,
        String,
    > {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let stmt = client
            .prepare_cached(
                "WITH ranked AS (
                SELECT gm.id, g.name AS group_name,
                       gm.sender_id, gm.content,
                       (EXTRACT(EPOCH FROM gm.sent_at) * 1000)::bigint AS ts,
                       gm.reply_to_id, gm.first_read_at,
                       gm.edited,
                       ROW_NUMBER() OVER (
                           PARTITION BY gm.group_id ORDER BY gm.id DESC
                       ) AS rn
                FROM group_messages gm
                JOIN groups g ON gm.group_id = g.id
                JOIN group_members gmem ON gmem.group_id = g.id AND gmem.user_id = $1
                LEFT JOIN hidden_messages h
                       ON h.kind = 2 AND h.msg_id = gm.id AND h.user_id = $1
                WHERE h.msg_id IS NULL
            )
            SELECT id, group_name, sender_id, content, ts, reply_to_id, first_read_at, edited
            FROM ranked
            WHERE rn <= $2
            ORDER BY id ASC",
            )
            .await
            .map_err(|e| e.to_string())?;

        let rows = client
            .query(&stmt, &[&user_id, &per_chat])
            .await
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for row in rows {
            let sender_id: String = row.get(2);
            let first_read_at: Option<chrono::DateTime<chrono::Utc>> = row.get(6);
            let is_sender = sender_id == user_id;
            let read_flag = first_read_at.is_some();

            out.push((
                row.get(0),
                row.get(1),
                sender_id,
                row.get(3),
                row.get(4),
                row.get(5),
                is_sender,
                read_flag,
                row.get(7),
            ));
        }
        Ok(out)
    }

    pub async fn update_group_message_content(
        &self,
        msg_id: i64,
        new_text: &str,
    ) -> Result<Option<String>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client.query_opt(
            "UPDATE group_messages SET content = $1, edited = true WHERE id = $2 RETURNING sender_id",
            &[&new_text, &msg_id],
        ).await.map_err(|e| format!("Ошибка обновления группового сообщения: {}", e))?;

        if let Some(row) = row_opt {
            Ok(Some(row.get(0)))
        } else {
            Ok(None)
        }
    }
}
