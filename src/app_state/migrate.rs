use deadpool_postgres::Pool;
use log::{info, warn};
use sha2::{Digest, Sha256};

use super::core::AppState;

impl AppState {
    // Переносим сюда функцию хэширования, она нужна и тут, и в user.rs
    pub fn compute_phone_hash(phone: &str) -> String {
        // Читаем PEPPER из переменных окружения (куда его положил main.rs)
        let pepper =
            std::env::var("PEPPER").unwrap_or_else(|_| crate::constants::PEPPER.to_string());

        let mut hasher = Sha256::new();
        hasher.update(phone.as_bytes());
        hasher.update(pepper.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    pub async fn init_db(pool: &Pool) -> Result<(), String> {
        let client = pool
            .get()
            .await
            .map_err(|e| format!("Ошибка получения клиента из пула: {}", e))?;

        let sql = r#"
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                phone TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                first_name TEXT,
                last_name TEXT,
                display_name TEXT,
                bio TEXT,
                phone_hash TEXT,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                last_seen BIGINT DEFAULT 0
            );
            -- Добавляем bio и phone_hash, если таблица уже существует
            ALTER TABLE users ADD COLUMN IF NOT EXISTS bio TEXT;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_hash TEXT;
            CREATE INDEX IF NOT EXISTS idx_users_phone_hash ON users(phone_hash);

            CREATE TABLE IF NOT EXISTS user_settings (
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                hide_phone BOOLEAN DEFAULT false,
                last_seen_privacy SMALLINT DEFAULT 0
            );
            INSERT INTO user_settings (user_id) SELECT id FROM users ON CONFLICT DO NOTHING;

            CREATE TABLE IF NOT EXISTS user_contacts (
                owner_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                contact_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                PRIMARY KEY (owner_id, contact_id)
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_name TEXT,
                last_seen TIMESTAMPTZ,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS messages (
                id BIGSERIAL PRIMARY KEY,
                sender_id TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                content TEXT NOT NULL,
                sent_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                edited BOOLEAN DEFAULT false,
                reply_to_id BIGINT,
                read_at TIMESTAMPTZ,
                delete_at BIGINT
            );
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                creator_id TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS group_members (
                group_id TEXT REFERENCES groups(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member')),
                joined_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (group_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS group_messages (
                id BIGSERIAL PRIMARY KEY,
                group_id TEXT REFERENCES groups(id) ON DELETE CASCADE,
                sender_id TEXT NOT NULL,
                content TEXT NOT NULL,
                sent_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                edited BOOLEAN DEFAULT false,
                reply_to_id BIGINT,
                first_read_at TIMESTAMPTZ,
                delete_at BIGINT
            );
            CREATE TABLE IF NOT EXISTS fcm_tokens (
                id BIGSERIAL PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                session_token TEXT REFERENCES sessions(token) ON DELETE CASCADE,
                token TEXT NOT NULL,
                device_name TEXT,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(token)
            );
            CREATE TABLE IF NOT EXISTS channels (
                id TEXT PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                creator_id TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS channel_subscribers (
                channel_id TEXT REFERENCES channels(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL,
                subscribed_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (channel_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS channel_messages (
                id BIGSERIAL PRIMARY KEY,
                channel_id TEXT REFERENCES channels(id) ON DELETE CASCADE,
                sender_id TEXT NOT NULL,
                content TEXT NOT NULL,
                sent_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                edited BOOLEAN DEFAULT false,
                reply_to_id BIGINT,
                delete_at BIGINT
            );
            CREATE TABLE IF NOT EXISTS channel_message_views (
                channel_msg_id BIGINT NOT NULL REFERENCES channel_messages(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL,
                viewed_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (channel_msg_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS hidden_messages (
                user_id TEXT NOT NULL,
                kind INTEGER NOT NULL,
                msg_id BIGINT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, kind, msg_id)
            );
            CREATE TABLE IF NOT EXISTS bans (
                id BIGSERIAL PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                reason TEXT NOT NULL,
                expires_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS message_reactions (
                kind SMALLINT NOT NULL,
                msg_id BIGINT NOT NULL,
                user_id TEXT NOT NULL,
                emoji TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (kind, msg_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS group_permissions (
                group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
                type TEXT NOT NULL,
                permissions TEXT[] NOT NULL DEFAULT '{}',
                PRIMARY KEY (group_id, type)
            );
            -- Каналы: роли подписчиков (owner/admin/subscriber) и права по
            -- аналогии с группами. type = 'user' — база подписчиков,
            -- 'admin' — база админов, иначе user_id персональных прав.
            CREATE TABLE IF NOT EXISTS channel_permissions (
                channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                type TEXT NOT NULL,
                permissions TEXT[] NOT NULL DEFAULT '{}',
                PRIMARY KEY (channel_id, type)
            );
            ALTER TABLE channel_subscribers
                ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'subscriber';
            UPDATE channel_subscribers cs SET role = 'owner'
                FROM channels c
                WHERE cs.channel_id = c.id AND cs.user_id = c.creator_id
                  AND cs.role <> 'owner';

            -- Группа: name — отображаемое имя, username — короткая ссылка-идентификатор
            -- (латиница, цифры, подчёркивание). Падает без решётки: '#user' —
            -- это адрес на клиенте, а не содержимое поля.
            ALTER TABLE groups ADD COLUMN IF NOT EXISTS username TEXT;
            ALTER TABLE groups ADD COLUMN IF NOT EXISTS description TEXT;
            -- Виден ли список участников всем: по умолчанию да.
            ALTER TABLE groups ADD COLUMN IF NOT EXISTS members_visible BOOLEAN NOT NULL DEFAULT TRUE;
            -- Уникальный индекс снимаем на время правки: промежуточные значения
            -- могут совпадать (например, две чисто русские ссылки дают пустую
            -- строку), а итог обязан быть уникальным.
            DROP INDEX IF EXISTS idx_groups_username;
            UPDATE groups SET username = LOWER(REGEXP_REPLACE(name, '[^A-Za-z0-9_]', '_'))
                WHERE username IS NULL;
            -- Кириллица не должна просачиваться в ссылку: всё, что не латиница,
            -- цифра или подчёркивание, вырезаем и схлопываем подряд идущие '_'.
            UPDATE groups
                SET username = TRIM(BOTH '_' FROM REGEXP_REPLACE(REGEXP_REPLACE(LTRIM(COALESCE(username, ''), '#'), '[^A-Za-z0-9_]', '', 'g'), '_+', '_', 'g'));
            -- Если от названия ничего не осталось ('Ансамбль', 'тест'), слаг
            -- строим из id — он гарантированно уникален и латинский.
            UPDATE groups
                SET username = 'group_' || SUBSTRING(REPLACE(id, '-', ''), 1, 8)
                WHERE username IS NULL OR username = '' OR LENGTH(username) < 3;
            UPDATE groups SET username = username || '_' || SUBSTRING(REPLACE(id, '-', ''), 1, 8)
                WHERE username IN (SELECT username FROM groups GROUP BY username HAVING COUNT(*) > 1);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_groups_username ON groups(LOWER(username));


            -- Закреплённые сообщения: NULL = не закреплено.
            ALTER TABLE messages ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;
            ALTER TABLE group_messages ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;
            ALTER TABLE channel_messages ADD COLUMN IF NOT EXISTS pinned_at TIMESTAMPTZ;

            CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id);
            CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id);
            CREATE INDEX IF NOT EXISTS idx_group_messages_group ON group_messages(group_id);
            CREATE INDEX IF NOT EXISTS idx_channel_messages_channel ON channel_messages(channel_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_fcm_user ON fcm_tokens(user_id);
            CREATE INDEX IF NOT EXISTS idx_fcm_session ON fcm_tokens(session_token);
            CREATE INDEX IF NOT EXISTS idx_hidden_user ON hidden_messages(user_id);
            -- Поиск по сообщениям через ILIKE: pg_trgm + GIN ускоряют
            -- подстрочный поиск без полного перебора таблиц.
            CREATE EXTENSION IF NOT EXISTS pg_trgm;
            CREATE INDEX IF NOT EXISTS idx_messages_content_trgm
                ON messages USING GIN (content gin_trgm_ops);
            CREATE INDEX IF NOT EXISTS idx_group_messages_content_trgm
                ON group_messages USING GIN (content gin_trgm_ops);
            CREATE INDEX IF NOT EXISTS idx_channel_messages_content_trgm
                ON channel_messages USING GIN (content gin_trgm_ops);
        "#;

        client
            .batch_execute(sql)
            .await
            .map_err(|e| format!("Ошибка создания таблиц PG: {}", e))?;

        let _ = client.execute("INSERT INTO users (id, username, phone, password_hash, display_name) VALUES ('system', 'system', '0000000000', '*', 'VartChat System') ON CONFLICT (id) DO NOTHING", &[]).await;
        let _ = client
            .execute(
                "INSERT INTO user_settings (user_id) VALUES ('system') ON CONFLICT DO NOTHING",
                &[],
            )
            .await;

        // ==================== V5: МИГРАЦИЯ ДАННЫХ ====================
        info!("Проверяем необходимость миграции phone_hash...");

        let rows = client
            .query(
                "SELECT id, phone FROM users WHERE phone_hash IS NULL AND phone != '0000000000'",
                &[],
            )
            .await
            .map_err(|e| format!("Ошибка выборки для миграции: {}", e))?;

        if !rows.is_empty() {
            info!(
                "Миграция: найдено {} пользователей без phone_hash. Заполняем...",
                rows.len()
            );

            for row in rows {
                let user_id: String = row.get(0);
                let phone: String = row.get(1);
                let hash = Self::compute_phone_hash(&phone);

                let _ = client
                    .execute(
                        "UPDATE users SET phone_hash = $1 WHERE id = $2",
                        &[&hash, &user_id],
                    )
                    .await
                    .map_err(|e| format!("Ошибка записи phone_hash: {}", e))?;
            }
            info!("Миграция: успешно заполнены хэши для всех пользователей.");
        } else {
            info!("Миграция: все пользователи уже имеют phone_hash.");
        }
        // ==========================================================

        // Кириллические названия выше превратились в ссылки-заглушки
        // 'group_<id>'. Строим осмысленный слаг транслитерацией,
        // не трогая уже нормальные латинские ссылки.
        if let Ok(rows) = client
            .query("SELECT id, name, username FROM groups", &[])
            .await
        {
            for row in rows {
                let id: String = row.get(0);
                let name: Option<String> = row.get(1);
                let username: Option<String> = row.get(2);
                let current = username.unwrap_or_default();
                if !current.is_empty() && !current.starts_with("group_") {
                    continue;
                }
                let slug = slugify_group_name(&name.clone().unwrap_or_default());
                if slug.chars().count() < 3 {
                    continue;
                }
                let taken = client
                    .query_opt(
                        "SELECT 1 FROM groups WHERE LOWER(username) = LOWER($1) AND id <> $2",
                        &[&slug, &id],
                    )
                    .await
                    .ok()
                    .flatten();
                let final_slug = if taken.is_some() {
                    let tail: String = id.replace('-', "").chars().take(8).collect();
                    format!("{}_{}", slug, tail)
                } else {
                    slug
                };
                if let Err(e) = client
                    .execute(
                        "UPDATE groups SET username = $2 WHERE id = $1",
                        &[&id, &final_slug],
                    )
                    .await
                {
                    warn!("Не удалось обновить ссылку группы {:?}: {}", name, e);
                }
            }
        }

        match client
            .query(
                "SELECT name, username FROM groups ORDER BY LOWER(username)",
                &[],
            )
            .await
        {
            Ok(rows) => {
                info!(
                    "Группы после миграции (name → username): {} шт.",
                    rows.len()
                );
                for row in rows {
                    let name: Option<String> = row.get(0);
                    let username: Option<String> = row.get(1);
                    info!(
                        "  name={:?} username={:?}",
                        name.unwrap_or_default(),
                        username.unwrap_or_default()
                    );
                }
            }
            Err(e) => warn!("Не удалось прочитать список групп: {}", e),
        }

        info!(
            "База данных PostgreSQL успешно инициализирована (с поддержкой V{}).",
            crate::constants::CURRENT_PROTO_VERSION
        );
        Ok(())
    }
}

/// Буква кириллицы в латиницу для короткой ссылки группы.
fn translit_group_char(c: char) -> Option<&'static str> {
    Some(match c {
        'а' => "a",
        'б' => "b",
        'в' => "v",
        'г' => "g",
        'д' => "d",
        'е' => "e",
        'ё' => "e",
        'ж' => "zh",
        'з' => "z",
        'и' => "i",
        'й' => "y",
        'к' => "k",
        'л' => "l",
        'м' => "m",
        'н' => "n",
        'о' => "o",
        'п' => "p",
        'р' => "r",
        'с' => "s",
        'т' => "t",
        'у' => "u",
        'ф' => "f",
        'х' => "h",
        'ц' => "c",
        'ч' => "ch",
        'ш' => "sh",
        'щ' => "sch",
        'ъ' => "",
        'ы' => "y",
        'ь' => "",
        'э' => "e",
        'ю' => "yu",
        'я' => "ya",
        _ => return None,
    })
}

/// Осмысленная ссылка из названия группы: «Ансамбль» → «ansambl».
fn slugify_group_name(name: &str) -> String {
    let mut raw = String::new();
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            raw.push(ch);
        } else if ch.is_whitespace() || ch == '_' || ch == '-' {
            raw.push('_');
        } else if let Some(latin) = translit_group_char(ch) {
            raw.push_str(latin);
        }
    }
    let mut collapsed = String::new();
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch == '_' {
            if !prev_underscore {
                collapsed.push('_');
            }
            prev_underscore = true;
        } else {
            collapsed.push(ch);
            prev_underscore = false;
        }
    }
    let trimmed = collapsed.trim_matches('_');
    let limited: String = trimmed.chars().take(32).collect();
    limited
}
