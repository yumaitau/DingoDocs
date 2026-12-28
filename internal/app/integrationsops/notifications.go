package integrationsops

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// NotificationProviders mirrors notificationProviders.
var NotificationProviders = []string{"in_app", "smtp", "teams", "slack", "discord", "webhook"}

// AIProviders mirrors aiProviders.
var AIProviders = []string{"ollama", "openai", "anthropic"}

// AIConfirmation mirrors aiConfirmation.
const AIConfirmation = "I confirm this data may be sent to the configured AI provider"

// ChannelConfiguration mirrors ChannelConfiguration. Field order and
// omitempty match JSON.stringify of {userId, to, url} / {url, to, userId}
// with undefined members dropped (only presence matters to the decoder).
type ChannelConfiguration struct {
	URL    string `json:"url,omitempty"`
	To     string `json:"to,omitempty"`
	UserID string `json:"userId,omitempty"`
}

// ChannelInput mirrors createNotificationChannel's input.
type ChannelInput struct {
	Name          string
	Provider      string
	Configuration ChannelConfiguration
}

// CreatedChannel is {id}.
type CreatedChannel struct {
	ID string `json:"id"`
}

func (s *Service) validateChannelConfiguration(ctx context.Context, provider string, c ChannelConfiguration) (ChannelConfiguration, error) {
	if !slices.Contains(NotificationProviders, provider) {
		return ChannelConfiguration{}, fieldError([]any{"provider"}, "invalid_value", enumMessage(NotificationProviders))
	}
	switch provider {
	case "in_app":
		userID, err := checkString([]any{}, c.UserID, c.UserID != "", strRule{format: "uuid"})
		if err != nil {
			return ChannelConfiguration{}, err
		}
		return ChannelConfiguration{UserID: userID}, nil
	case "smtp":
		to, err := checkString([]any{}, c.To, c.To != "", strRule{format: "email"})
		if err != nil {
			return ChannelConfiguration{}, err
		}
		return ChannelConfiguration{To: to}, nil
	case "teams", "slack", "discord", "webhook":
		rawURL, err := checkString([]any{}, c.URL, c.URL != "", strRule{format: "url"})
		if err != nil {
			return ChannelConfiguration{}, err
		}
		normalised, err := assertPublicURL(ctx, rawURL, s.outboundOptions())
		if err != nil {
			return ChannelConfiguration{}, domainURLError(err)
		}
		return ChannelConfiguration{URL: normalised}, nil
	default:
		return ChannelConfiguration{}, fieldError([]any{"provider"}, "invalid_value", enumMessage(NotificationProviders))
	}
}

// CreateNotificationChannel mirrors createNotificationChannel.
func (s *Service) CreateNotificationChannel(ctx context.Context, a authz.Actor, in ChannelInput) (CreatedChannel, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return CreatedChannel{}, apperr.Domain("Notification channel name is required")
	}
	if utf8.RuneCountInString(name) > 100 {
		return CreatedChannel{}, apperr.Domain("Notification channel name must be at most 100 characters")
	}
	cfg, err := s.validateChannelConfiguration(ctx, in.Provider, in.Configuration)
	if err != nil {
		return CreatedChannel{}, err
	}
	if !db.IsUUID(a.OrganisationID) {
		return CreatedChannel{}, apperr.Domain("Organisation was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return CreatedChannel{}, apperr.Domain("API key does not have an attributable owner")
	}
	var out CreatedChannel
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		if in.Provider == "in_app" && cfg.UserID != "" {
			var exists bool
			if err := q.QueryRow(ctx, `select exists(select 1 from organisation_members m
join organisations o on o.id = m.organisation_id
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null and o.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())))`, a.OrganisationID, cfg.UserID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return apperr.Domain("in-app notifications require an organisation member")
			}
		}
		config, err := marshalJS(cfg)
		if err != nil {
			return err
		}
		encrypted, err := s.encrypt(string(config))
		if err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `insert into notification_channels (organisation_id, name, provider, configuration_encrypted, created_by)
values ($1, $2, $3, $4, $5) returning id::text`, a.OrganisationID, name, in.Provider, encrypted, nullable(a.UserID)).Scan(&out.ID); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "notification_channel.created", "notification_channel", out.ID,
			map[string]any{"provider": in.Provider})
	})
	return out, err
}

// SetNotificationChannelEnabled pauses or resumes deliveries for a channel.
func (s *Service) SetNotificationChannelEnabled(ctx context.Context, a authz.Actor, channelID string, enabled bool) error {
	if !db.IsUUID(channelID) || !db.IsUUID(a.OrganisationID) {
		return apperr.NotFound("Notification channel was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return apperr.Domain("API key does not have an attributable owner")
	}
	return s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var provider string
		err := q.QueryRow(ctx, `update notification_channels set enabled = $3
where id = $1 and organisation_id = $2 returning provider`,
			channelID, a.OrganisationID, enabled).Scan(&provider)
		if isNoRows(err) {
			return apperr.NotFound("Notification channel was not found")
		}
		if err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "notification_channel.updated", "notification_channel", channelID,
			map[string]any{"provider": provider, "enabled": enabled})
	})
}

// DeleteNotificationChannel permanently removes a channel and cascades its pending deliveries.
func (s *Service) DeleteNotificationChannel(ctx context.Context, a authz.Actor, channelID string) error {
	if !db.IsUUID(channelID) || !db.IsUUID(a.OrganisationID) {
		return apperr.NotFound("Notification channel was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return apperr.Domain("API key does not have an attributable owner")
	}
	return s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var provider string
		err := q.QueryRow(ctx, `delete from notification_channels where id = $1 and organisation_id = $2 returning provider`,
			channelID, a.OrganisationID).Scan(&provider)
		if isNoRows(err) {
			return apperr.NotFound("Notification channel was not found")
		}
		if err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "notification_channel.deleted", "notification_channel", channelID,
			map[string]any{"provider": provider})
	})
}

var eventTypePattern = regexp.MustCompile(`^[a-z0-9_.-]{2,80}$`)

// NotificationMessage mirrors deliverySchema's input (strict: callers
// cannot pass body or other content).
type NotificationMessage struct {
	EventType string
	Recipient *string
	Title     string
	ActionURL *string
}

func validateNotificationMessage(m NotificationMessage) (NotificationMessage, error) {
	if !eventTypePattern.MatchString(m.EventType) {
		return m, fieldError([]any{"eventType"}, "invalid_format", "Invalid string: must match pattern /^[a-z0-9_.-]{2,80}$/")
	}
	if m.Recipient != nil {
		if strings.ContainsAny(*m.Recipient, "\r\n\x00") {
			return m, fieldError([]any{"recipient"}, "custom", "Recipient must not contain control characters")
		}
		r := strings.TrimSpace(*m.Recipient)
		if utf8.RuneCountInString(r) > 320 {
			return m, fieldError([]any{"recipient"}, "too_big", "Too big: expected string to have <=320 characters")
		}
		m.Recipient = &r
	}
	if strings.ContainsAny(m.Title, "\r\n\x00") {
		return m, fieldError([]any{"title"}, "custom", "Title must not contain control characters")
	}
	m.Title = strings.TrimSpace(m.Title)
	if n := utf8.RuneCountInString(m.Title); n < 2 {
		return m, fieldError([]any{"title"}, "too_small", "Too small: expected string to have >=2 characters")
	} else if n > 160 {
		return m, fieldError([]any{"title"}, "too_big", "Too big: expected string to have <=160 characters")
	}
	if m.ActionURL != nil {
		if utf8.RuneCountInString(*m.ActionURL) > 500 {
			return m, fieldError([]any{"actionUrl"}, "too_big", "Too big: expected string to have <=500 characters")
		}
		if !IsSafeInternalPath(*m.ActionURL) {
			return m, fieldError([]any{"actionUrl"}, "custom", "Action URL must be a relative path")
		}
	}
	return m, nil
}

// QueueNotification mirrors queueNotification (caller's transaction).
func (s *Service) QueueNotification(ctx context.Context, organisationID, channelID string, m NotificationMessage) (string, error) {
	m, err := validateNotificationMessage(m)
	if err != nil {
		return "", err
	}
	if !db.IsUUID(channelID) || !db.IsUUID(organisationID) {
		return "", apperr.Domain("Notification channel is unavailable")
	}
	var id string
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var channelRowID string
		err := q.QueryRow(ctx, `select c.id::text from notification_channels c
join organisations o on o.id = c.organisation_id
where c.id = $1 and c.organisation_id = $2 and o.deleted_at is null and c.enabled = true limit 1 for share of c`, channelID, organisationID).Scan(&channelRowID)
		if isNoRows(err) {
			return apperr.Domain("Notification channel is unavailable")
		}
		if err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `insert into notification_deliveries (organisation_id, channel_id, event_type, recipient, title, action_url)
values ($1, $2, $3, $4, $5, $6) returning id::text`, organisationID, channelID, m.EventType, m.Recipient, m.Title, m.ActionURL).Scan(&id); err != nil {
			return err
		}
		return insertJob(ctx, q, organisationID, "notification.deliver", map[string]any{"deliveryId": id}, "notification:"+id, 5, false)
	})
	return id, err
}
