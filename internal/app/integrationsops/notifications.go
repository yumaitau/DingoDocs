package integrationsops

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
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

func (s *Service) validateChannelConfiguration(ctx context.Context, provider string, c ChannelConfiguration) error {
	switch provider {
	case "in_app":
		_, err := checkString([]any{}, c.UserID, c.UserID != "", strRule{format: "uuid"})
		if err != nil {
			return err
		}
	case "smtp":
		if _, err := checkString([]any{}, c.To, c.To != "", strRule{format: "email"}); err != nil {
			return err
		}
	default:
		if _, err := checkString([]any{}, c.URL, c.URL != "", strRule{format: "url"}); err != nil {
			return err
		}
		if _, err := assertPublicURL(ctx, c.URL, s.outboundOptions()); err != nil {
			return domainURLError(err)
		}
	}
	return nil
}

// CreateNotificationChannel mirrors createNotificationChannel.
func (s *Service) CreateNotificationChannel(ctx context.Context, a authz.Actor, in ChannelInput) (CreatedChannel, error) {
	if err := s.validateChannelConfiguration(ctx, in.Provider, in.Configuration); err != nil {
		return CreatedChannel{}, err
	}
	var out CreatedChannel
	err := s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		if in.Provider == "in_app" && in.Configuration.UserID != "" {
			var exists bool
			if err := q.QueryRow(ctx, `select exists(select 1 from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())))`, a.OrganisationID, in.Configuration.UserID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return apperr.Domain("in-app notifications require an organisation member")
			}
		}
		config, err := marshalJS(in.Configuration)
		if err != nil {
			return err
		}
		encrypted, err := s.encrypt(string(config))
		if err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `insert into notification_channels (organisation_id, name, provider, configuration_encrypted, created_by)
values ($1, $2, $3, $4, $5) returning id::text`, a.OrganisationID, strings.TrimSpace(in.Name), in.Provider, encrypted, a.UserID).Scan(&out.ID); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "notification_channel.created", "notification_channel", out.ID,
			map[string]any{"provider": in.Provider})
	})
	return out, err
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
		r := strings.TrimSpace(*m.Recipient)
		if utf8.RuneCountInString(r) > 320 {
			return m, fieldError([]any{"recipient"}, "too_big", "Too big: expected string to have <=320 characters")
		}
		m.Recipient = &r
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
	var id string
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var channelRowID string
		err := q.QueryRow(ctx, `select id::text from notification_channels
where id = $1 and organisation_id = $2 and enabled = true limit 1 for share`, channelID, organisationID).Scan(&channelRowID)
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
