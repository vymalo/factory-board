ALTER TABLE store_preflights DROP CONSTRAINT store_preflights_project_id_fkey;

ALTER TABLE board_cards DROP CONSTRAINT board_cards_project_id_fkey;

ALTER TABLE board_cards DROP CONSTRAINT board_cards_board_column_enum_check;

DROP INDEX store_preflights_project_id_key;

DROP INDEX projects_slug_key;

DROP INDEX board_cards_thread_id_key;

DROP TABLE store_preflights;

DROP TABLE projects;

DROP TABLE board_cards;

