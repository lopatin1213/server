use chrono::TimeZone;
use uuid::Uuid;

use super::core::AppState;

impl AppState {
    // ---- Каналы ----
    pub async fn create_channel(&self, name: &str, creator_id: &str) -> Result<(), String> {
        let channel_id = Uuid::new_v4().to_string();
        let mut client = self.db.get().await.map_err(|e| e.to_string())?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("Ошибка старта транзакции: {}", e))?;

        tx.execute(
            "INSERT INTO channels (id, name, creator_id) VALUES ($1, $2, $3)",
            &[&channel_id, &name, &creator_id],
        )
        .await
        .map_err(|e| format!("Ошибка создания канала: {}", e))?;

        tx.execute(
            "INSERT INTO channel_subscribers (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&channel_id, &creator_id],
        )
        .await
        .map_err(|e| format!("Ошибка подписки создателя: {}", e))?;

        tx.commit()
            .await
            .map_err(|e| format!("Ошибка коммита транзакции: {}", e))?;
        Ok(())
    }

    pub async fn subscribe_channel(&self, channel_name: &str, user_id: &str) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT id FROM channels WHERE name = $1", &[&channel_name])
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let channel_id: String = row.get(0);
            client.execute(
                "INSERT INTO channel_subscribers (channel_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&channel_id, &user_id],
            ).await.map_err(|e| format!("Ошибка подписки: {}", e))?;
            Ok(())
        } else {
            Err("Канал не найден".to_string())
        }
    }

    pub async fn unsubscribe_channel(
        &self,
        channel_name: &str,
        user_id: &str,
    ) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT id FROM channels WHERE name = $1", &[&channel_name])
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let channel_id: String = row.get(0);
            client
                .execute(
                    "DELETE FROM channel_subscribers WHERE channel_id = $1 AND user_id = $2",
                    &[&channel_id, &user_id],
                )
                .await
                .map_err(|e| format!("Ошибка отписки: {}", e))?;
            Ok(())
        } else {
            Err("Канал не найден".to_string())
        }
    }

    /// Полное удаление канала (только владелец).
    pub async fn delete_channel(&self, channel_name: &str, user_id: &str) -> Result<bool, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT creator_id FROM channels WHERE name = $1",
                &[&channel_name],
            )
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let creator_id: String = row.get(0);
            if creator_id != user_id {
                return Ok(false); // Не владелец
            }
            client
                .execute("DELETE FROM channels WHERE name = $1", &[&channel_name])
                .await
                .map_err(|e| format!("Ошибка удаления канала: {}", e))?;
            Ok(true)
        } else {
            Err("Канал не найден".to_string())
        }
    }

    pub async fn get_channel_subscribers(&self, channel_name: &str) -> Result<Vec<String>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client.query(
            "SELECT cs.user_id FROM channel_subscribers cs JOIN channels c ON cs.channel_id = c.id WHERE c.name = $1",
            &[&channel_name],
        ).await.map_err(|e| format!("Ошибка выполнения: {}", e))?;

        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    /// Базовые права обычного подписчика канала: по умолчанию канал
    /// только для чтения, всё сверх этого выдаётся в настройках канала.
    pub fn channel_default_user_permissions() -> Vec<String> {
        Vec::new()
    }

    /// Роль пользователя в канале: owner | admin | subscriber | "" (не подписан).
    pub async fn channel_role_of(
        &self,
        channel_name: &str,
        user_id: &str,
    ) -> Result<String, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT c.creator_id, COALESCE(cs.role, '') \
                 FROM channels c \
                 LEFT JOIN channel_subscribers cs ON cs.channel_id = c.id AND cs.user_id = $2 \
                 WHERE c.name = $1",
                &[&channel_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        let row = match row_opt {
            Some(r) => r,
            None => return Err("Канал не найден".to_string()),
        };
        let creator_id: String = row.get(0);
        if creator_id == user_id {
            return Ok("owner".to_string());
        }
        let db_role: String = row.get(1);
        if db_role == "admin" {
            Ok("admin".to_string())
        } else if db_role.is_empty() {
            Ok(String::new())
        } else {
            Ok("subscriber".to_string())
        }
    }

    /// Меняет роль подписчика. Владельца трогать нельзя.
    pub async fn set_channel_role(
        &self,
        channel_name: &str,
        user_id: &str,
        role: &str,
    ) -> Result<(), String> {
        if role != "admin" && role != "subscriber" {
            return Err("Допустимые роли: admin, subscriber".to_string());
        }
        let current = self.channel_role_of(channel_name, user_id).await?;
        if current.is_empty() {
            return Err("Пользователь не подписан на канал".to_string());
        }
        if current == "owner" {
            return Err("Нельзя изменить роль владельца канала".to_string());
        }
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE channel_subscribers SET role = $3 \
                 WHERE user_id = $2 AND channel_id = (SELECT id FROM channels WHERE name = $1)",
                &[&channel_name, &user_id, &role],
            )
            .await
            .map_err(|e| format!("Ошибка смены роли: {}", e))?;
        Ok(())
    }

    /// Права пользователя на действие в канале (та же модель, что у групп).
    pub async fn channel_has_permission(
        &self,
        channel_name: &str,
        user_id: &str,
        permission: &str,
    ) -> Result<bool, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT c.id, c.creator_id, COALESCE(cs.role, '') \
                 FROM channels c \
                 LEFT JOIN channel_subscribers cs ON cs.channel_id = c.id AND cs.user_id = $2 \
                 WHERE c.name = $1",
                &[&channel_name, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        let row = match row_opt {
            Some(r) => r,
            None => return Err("Канал не найден".to_string()),
        };
        let channel_id: String = row.get(0);
        let creator_id: String = row.get(1);
        let db_role: String = row.get(2);
        if creator_id == user_id {
            return Ok(true);
        }
        if db_role.is_empty() {
            return Ok(false);
        }
        let role = if db_role == "admin" { "admin" } else { "subscriber" };

        let personal = client
            .query_opt(
                "SELECT permissions FROM channel_permissions WHERE channel_id = $1 AND type = $2",
                &[&channel_id, &user_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        let granted: Vec<String> = if let Some(r) = personal {
            r.get(0)
        } else if role == "admin" {
            let admin_row = client
                .query_opt(
                    "SELECT permissions FROM channel_permissions WHERE channel_id = $1 AND type = 'admin'",
                    &[&channel_id],
                )
                .await
                .map_err(|e| e.to_string())?;
            if let Some(r) = admin_row {
                r.get(0)
            } else {
                let user_row = client
                    .query_opt(
                        "SELECT permissions FROM channel_permissions WHERE channel_id = $1 AND type = 'user'",
                        &[&channel_id],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                user_row
                    .map(|r| r.get::<_, Vec<String>>(0))
                    .unwrap_or_else(Self::channel_default_user_permissions)
            }
        } else {
            let user_row = client
                .query_opt(
                    "SELECT permissions FROM channel_permissions WHERE channel_id = $1 AND type = 'user'",
                    &[&channel_id],
                )
                .await
                .map_err(|e| e.to_string())?;
            user_row
                .map(|r| r.get::<_, Vec<String>>(0))
                .unwrap_or_else(Self::channel_default_user_permissions)
        };

        if granted.iter().any(|p| p == permission) {
            return Ok(true);
        }
        // Админ канала может писать всегда, как и админ группы.
        if permission == "write_message" {
            return Ok(role == "admin");
        }
        Ok(false)
    }

    /// Выдаёт или отзывает право у роли или конкретного подписчика.
    /// `permission_type` — 'user' (база подписчиков), 'admin' или user_id.
    pub async fn set_channel_permission(
        &self,
        channel_name: &str,
        permission_type: &str,
        permission: &str,
        enabled: bool,
    ) -> Result<(), String> {
        if permission_type == "user" && enabled && (permission == "delete" || permission == "promote")
        {
            return Err(format!(
                "Право {} выдаётся только администрации",
                permission
            ));
        }
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let channel_row = client
            .query_opt("SELECT id FROM channels WHERE name = $1", &[&channel_name])
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Канал не найден".to_string())?;
        let channel_id: String = channel_row.get(0);

        let current: Vec<String> = client
            .query_opt(
                "SELECT permissions FROM channel_permissions WHERE channel_id = $1 AND type = $2",
                &[&channel_id, &permission_type],
            )
            .await
            .map_err(|e| e.to_string())?
            .map(|r| r.get::<_, Vec<String>>(0))
            .unwrap_or_else(|| {
                if permission_type == "user" {
                    Self::channel_default_user_permissions()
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
                "INSERT INTO channel_permissions (channel_id, type, permissions) VALUES ($1, $2, $3) \
                 ON CONFLICT (channel_id, type) DO UPDATE SET permissions = EXCLUDED.permissions",
                &[&channel_id, &permission_type, &perms],
            )
            .await
            .map_err(|e| format!("Ошибка сохранения прав: {}", e))?;
        Ok(())
    }

    /// Все записи прав канала: (type, permissions).
    pub async fn get_channel_permissions(
        &self,
        channel_name: &str,
    ) -> Result<Vec<(String, Vec<String>)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT cp.type, cp.permissions FROM channel_permissions cp \
                 JOIN channels c ON cp.channel_id = c.id \
                 WHERE c.name = $1 ORDER BY cp.type",
                &[&channel_name],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    /// Подписчики канала с ролями и id: (username, user_id, role).
    pub async fn get_channel_roles_with_id(
        &self,
        channel_name: &str,
    ) -> Result<Vec<(String, String, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT cs.user_id, cs.role, c.creator_id FROM channel_subscribers cs \
                 JOIN channels c ON cs.channel_id = c.id WHERE c.name = $1 \
                 ORDER BY cs.subscribed_at, cs.user_id",
                &[&channel_name],
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let uid: String = r.get(0);
            let db_role: String = r.get(1);
            let creator_id: String = r.get(2);
            let role = if uid == creator_id {
                "owner".to_string()
            } else if db_role == "admin" {
                "admin".to_string()
            } else {
                "subscriber".to_string()
            };
            let username = self.resolve_username(&uid).await;
            out.push((username, uid, role));
        }
        out.sort_by_key(|(_, _, role)| match role.as_str() {
            "owner" => 0,
            "admin" => 1,
            _ => 2,
        });
        Ok(out)
    }

    pub async fn store_channel_message(
        &self,
        channel_name: &str,
        sender_id: &str,
        content: &str,
        timestamp: i64,
        reply_to_id: Option<i64>,
    ) -> Result<i64, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt("SELECT id FROM channels WHERE name = $1", &[&channel_name])
            .await
            .map_err(|e| format!("Ошибка выполнения: {}", e))?;

        if let Some(row) = row_opt {
            let channel_id: String = row.get(0);
            let dt = chrono::Utc.timestamp_millis_opt(timestamp).unwrap();

            let inserted = client.query_one(
                "INSERT INTO channel_messages (channel_id, sender_id, content, sent_at, reply_to_id) \
                 VALUES ($1, $2, $3, $4, $5) RETURNING id",
                &[&channel_id, &sender_id, &content, &dt, &reply_to_id],
            ).await.map_err(|e| format!("Ошибка сохранения сообщения канала: {}", e))?;

            Ok(inserted.get(0))
        } else {
            Err("Канал не найден".to_string())
        }
    }

    pub async fn get_recent_channels(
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
            u32,
            bool,
        )>,
        String,
    > {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let stmt = client
            .prepare_cached(
                "WITH ranked AS (
                SELECT cm.id, c.name AS channel_name,
                       cm.sender_id, cm.content,
                       (EXTRACT(EPOCH FROM cm.sent_at) * 1000)::bigint AS ts,
                       cm.reply_to_id,
                       cm.edited,
                       (SELECT COUNT(*) FROM channel_message_views v
                        WHERE v.channel_msg_id = cm.id) AS views,
                       ROW_NUMBER() OVER (
                           PARTITION BY cm.channel_id ORDER BY cm.id DESC
                       ) AS rn
                FROM channel_messages cm
                JOIN channels c ON cm.channel_id = c.id
                JOIN channel_subscribers cs ON cs.channel_id = c.id AND cs.user_id = $1
                LEFT JOIN hidden_messages h
                       ON h.kind = 3 AND h.msg_id = cm.id AND h.user_id = $1
                WHERE h.msg_id IS NULL
            )
            SELECT id, channel_name, sender_id, content, ts, reply_to_id, views, edited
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
            let views: i64 = row.get(6);
            let v = views as u32;

            out.push((
                row.get(0),
                row.get(1),
                row.get(2),
                row.get(3),
                row.get(4),
                row.get(5),
                true,
                v > 0,
                v,
                row.get(7),
            ));
        }
        Ok(out)
    }

    pub async fn lookup_channel_message(
        &self,
        msg_id: i64,
    ) -> Result<Option<(String, String, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT c.name, c.creator_id, cm.sender_id \
             FROM channel_messages cm JOIN channels c ON cm.channel_id = c.id \
             WHERE cm.id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| e.to_string())?;

        if let Some(row) = row_opt {
            Ok(Some((row.get(0), row.get(1), row.get(2))))
        } else {
            Ok(None)
        }
    }

    /// Закрепляет сообщение канала. Лимит — 5 на канал.
    pub async fn pin_channel_message(&self, msg_id: i64) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "SELECT c.name, cm.pinned_at FROM channel_messages cm \
                 JOIN channels c ON cm.channel_id = c.id WHERE cm.id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        let row = row_opt.ok_or_else(|| "Сообщение не найдено".to_string())?;

        let channel_name: String = row.get(0);
        let already: Option<chrono::DateTime<chrono::Utc>> = row.get(1);
        if already.is_some() {
            return Ok(());
        }

        let count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM channel_messages cm JOIN channels c ON cm.channel_id = c.id \
                 WHERE c.name = $1 AND cm.pinned_at IS NOT NULL",
                &[&channel_name],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);

        if count >= 5 {
            return Err("В канале уже 5 закреплённых сообщений".to_string());
        }

        client
            .execute(
                "UPDATE channel_messages SET pinned_at = NOW() WHERE id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| format!("Ошибка закрепления: {}", e))?;
        Ok(())
    }

    pub async fn unpin_channel_message(&self, msg_id: i64) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE channel_messages SET pinned_at = NULL WHERE id = $1",
                &[&msg_id],
            )
            .await
            .map_err(|e| format!("Ошибка снятия закрепления: {}", e))?;
        Ok(())
    }

    pub async fn get_pinned_channel(&self, channel_name: &str) -> Result<Vec<i64>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT cm.id FROM channel_messages cm JOIN channels c ON cm.channel_id = c.id \
                 WHERE c.name = $1 AND cm.pinned_at IS NOT NULL ORDER BY cm.pinned_at",
                &[&channel_name],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }
    pub async fn delete_channel_message(&self, msg_id: i64) -> Result<(), String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        client
            .execute("DELETE FROM channel_messages WHERE id = $1", &[&msg_id])
            .await
            .map_err(|e| format!("Ошибка удаления: {}", e))?;
        Ok(())
    }

    pub async fn update_channel_message_content(
        &self,
        msg_id: i64,
        new_text: &str,
    ) -> Result<Option<(String, String, String)>, String> {
        let client = self.db.get().await.map_err(|e| e.to_string())?;
        let row_opt = client
            .query_opt(
                "UPDATE channel_messages SET content = $1, edited = true WHERE id = $2 \
             RETURNING (SELECT name FROM channels WHERE id = channel_id), \
                       (SELECT creator_id FROM channels WHERE id = channel_id), \
                       sender_id",
                &[&new_text, &msg_id],
            )
            .await
            .map_err(|e| format!("Ошибка обновления сообщения канала: {}", e))?;

        if let Some(row) = row_opt {
            Ok(Some((row.get(0), row.get(1), row.get(2))))
        } else {
            Ok(None)
        }
    }
}
