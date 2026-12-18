-- Daily click totals per link, and the referring host names behind them.
-- Rows go when their link is deleted.

-- +goose Up
CREATE TABLE click_daily (
    link_id  bigint NOT NULL REFERENCES links (id) ON DELETE CASCADE,
    day      date NOT NULL,
    clicks   bigint NOT NULL DEFAULT 0 CHECK (clicks >= 0),
    previews bigint NOT NULL DEFAULT 0 CHECK (previews >= 0),
    PRIMARY KEY (link_id, day)
);

CREATE TABLE referrer_daily (
    link_id bigint NOT NULL REFERENCES links (id) ON DELETE CASCADE,
    day     date NOT NULL,
    host    text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253 AND host = lower(host)),
    clicks  bigint NOT NULL CHECK (clicks >= 0),
    PRIMARY KEY (link_id, day, host)
);

-- +goose Down
DROP TABLE referrer_daily;
DROP TABLE click_daily;
