package watchdog

import (
	"os"
	"testing"
	"time"

	"github.com/TwiN/gatus/v5/alerting"
	"github.com/TwiN/gatus/v5/alerting/alert"
	"github.com/TwiN/gatus/v5/alerting/provider/clickup"
	"github.com/TwiN/gatus/v5/alerting/provider/custom"
	"github.com/TwiN/gatus/v5/alerting/provider/datadog"
	"github.com/TwiN/gatus/v5/alerting/provider/discord"
	"github.com/TwiN/gatus/v5/alerting/provider/email"
	"github.com/TwiN/gatus/v5/alerting/provider/ifttt"
	"github.com/TwiN/gatus/v5/alerting/provider/line"
	"github.com/TwiN/gatus/v5/alerting/provider/matrix"
	"github.com/TwiN/gatus/v5/alerting/provider/mattermost"
	"github.com/TwiN/gatus/v5/alerting/provider/messagebird"
	"github.com/TwiN/gatus/v5/alerting/provider/newrelic"
	"github.com/TwiN/gatus/v5/alerting/provider/pagerduty"
	"github.com/TwiN/gatus/v5/alerting/provider/plivo"
	"github.com/TwiN/gatus/v5/alerting/provider/pushover"
	"github.com/TwiN/gatus/v5/alerting/provider/signl4"
	"github.com/TwiN/gatus/v5/alerting/provider/slack"
	"github.com/TwiN/gatus/v5/alerting/provider/teams"
	"github.com/TwiN/gatus/v5/alerting/provider/telegram"
	"github.com/TwiN/gatus/v5/alerting/provider/twilio"
	"github.com/TwiN/gatus/v5/alerting/provider/vonage"
	"github.com/TwiN/gatus/v5/alerting/provider/zapier"
	"github.com/TwiN/gatus/v5/config"
	"github.com/TwiN/gatus/v5/config/endpoint"
)

func TestHandleAlerting(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypeCustom,
				Enabled:          &enabled,
				FailureThreshold: 2,
				SuccessThreshold: 3,
				SendOnResolved:   &enabled,
				Triggered:        false,
			},
		},
	}

	verify(t, ep, 0, 0, false, "The alert shouldn't start triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, false, "The alert shouldn't have triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 2, 0, true, "The alert should've triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 3, 0, true, "The alert should still be triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 4, 0, true, "The alert should still be triggered")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, true, "The alert should still be triggered (because endpoint.Alerts[0].SuccessThreshold is 3)")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 2, true, "The alert should still be triggered (because endpoint.Alerts[0].SuccessThreshold is 3)")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 3, false, "The alert should've been resolved")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 4, false, "The alert should no longer be triggered")
}

func TestHandleAlertingWhenAlertingConfigIsNil(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()
	HandleAlerting(nil, nil, nil)
}

func TestHandleAlertingWithBadAlertProvider(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	enabled := true
	ep := &endpoint.Endpoint{
		URL: "http://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypeCustom,
				Enabled:          &enabled,
				FailureThreshold: 1,
				SuccessThreshold: 1,
				SendOnResolved:   &enabled,
				Triggered:        false,
			},
		},
	}

	verify(t, ep, 0, 0, false, "The alert shouldn't start triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, &alerting.Config{})
	verify(t, ep, 1, 0, false, "The alert shouldn't have triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, &alerting.Config{})
	verify(t, ep, 2, 0, false, "The alert shouldn't have triggered, because the provider wasn't configured properly")
}

func TestHandleAlertingWhenTriggeredAlertIsAlmostResolvedButendpointStartFailingAgain(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypeCustom,
				Enabled:          &enabled,
				FailureThreshold: 2,
				SuccessThreshold: 3,
				SendOnResolved:   &enabled,
				Triggered:        true,
			},
		},
		NumberOfFailuresInARow: 1,
	}

	// This test simulate an alert that was already triggered
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 2, 0, true, "The alert was already triggered at the beginning of this test")
}

func TestHandleAlertingWhenTriggeredAlertIsResolvedButSendOnResolvedIsFalse(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
	enabled := true
	disabled := false
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypeCustom,
				Enabled:          &enabled,
				FailureThreshold: 1,
				SuccessThreshold: 1,
				SendOnResolved:   &disabled,
				Triggered:        true,
			},
		},
		NumberOfFailuresInARow: 1,
	}

	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, false, "The alert should've been resolved")
}

func TestHandleAlertingWhenTriggeredAlertIsResolvedPagerDuty(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			PagerDuty: &pagerduty.AlertProvider{
				DefaultConfig: pagerduty.Config{
					IntegrationKey: "00000000000000000000000000000000",
				},
			},
		},
	}
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypePagerDuty,
				Enabled:          &enabled,
				FailureThreshold: 1,
				SuccessThreshold: 1,
				SendOnResolved:   &enabled,
				Triggered:        false,
			},
		},
		NumberOfFailuresInARow: 0,
	}

	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, true, "")

	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, false, "The alert should've been resolved")
}

func TestHandleAlertingWhenTriggeredAlertIsResolvedPushover(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Pushover: &pushover.AlertProvider{
				DefaultConfig: pushover.Config{
					ApplicationToken: "000000000000000000000000000000",
					UserKey:          "000000000000000000000000000000",
				},
			},
		},
	}
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypePushover,
				Enabled:          &enabled,
				FailureThreshold: 1,
				SuccessThreshold: 1,
				SendOnResolved:   &enabled,
				Triggered:        false,
			},
		},
		NumberOfFailuresInARow: 0,
	}

	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, true, "")

	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, false, "The alert should've been resolved")
}

func TestHandleAlertingWithProviderThatReturnsAnError(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()
	enabled := true
	scenarios := []struct {
		Name           string
		AlertingConfig *alerting.Config
		AlertType      alert.Type
	}{
		{
			Name:      "custom",
			AlertType: alert.TypeCustom,
			AlertingConfig: &alerting.Config{
				Custom: &custom.AlertProvider{
					DefaultConfig: custom.Config{
						URL:    "https://twin.sh/health",
						Method: "GET",
					},
				},
			},
		},
		{
			Name:      "datadog",
			AlertType: alert.TypeDatadog,
			AlertingConfig: &alerting.Config{
				Datadog: &datadog.AlertProvider{
					DefaultConfig: datadog.Config{
						APIKey: "test-key",
					},
				},
			},
		},
		{
			Name:      "discord",
			AlertType: alert.TypeDiscord,
			AlertingConfig: &alerting.Config{
				Discord: &discord.AlertProvider{
					DefaultConfig: discord.Config{
						WebhookURL: "https://example.com",
					},
				},
			},
		},
		{
			Name:      "email",
			AlertType: alert.TypeEmail,
			AlertingConfig: &alerting.Config{
				Email: &email.AlertProvider{
					DefaultConfig: email.Config{
						From:     "from@example.com",
						Password: "hunter2",
						Host:     "mail.example.com",
						Port:     587,
						To:       "to@example.com",
					},
				},
			},
		},
		{
			Name:      "ifttt",
			AlertType: alert.TypeIFTTT,
			AlertingConfig: &alerting.Config{
				IFTTT: &ifttt.AlertProvider{
					DefaultConfig: ifttt.Config{
						WebhookKey: "test-key",
						EventName:  "test-event",
					},
				},
			},
		},
		{
			Name:      "line",
			AlertType: alert.TypeLine,
			AlertingConfig: &alerting.Config{
				Line: &line.AlertProvider{
					DefaultConfig: line.Config{
						ChannelAccessToken: "test-token",
						UserIDs:            []string{"test-user"},
					},
				},
			},
		},
		{
			Name:      "mattermost",
			AlertType: alert.TypeMattermost,
			AlertingConfig: &alerting.Config{
				Mattermost: &mattermost.AlertProvider{
					DefaultConfig: mattermost.Config{
						WebhookURL: "https://example.com",
					},
				},
			},
		},
		{
			Name:      "messagebird",
			AlertType: alert.TypeMessagebird,
			AlertingConfig: &alerting.Config{
				Messagebird: &messagebird.AlertProvider{
					DefaultConfig: messagebird.Config{
						AccessKey:  "1",
						Originator: "2",
						Recipients: "3",
					},
				},
			},
		},
		{
			Name:      "newrelic",
			AlertType: alert.TypeNewRelic,
			AlertingConfig: &alerting.Config{
				NewRelic: &newrelic.AlertProvider{
					DefaultConfig: newrelic.Config{
						InsertKey: "test-key",
						AccountID: "test-account",
					},
				},
			},
		},
		{
			Name:      "pagerduty",
			AlertType: alert.TypePagerDuty,
			AlertingConfig: &alerting.Config{
				PagerDuty: &pagerduty.AlertProvider{
					DefaultConfig: pagerduty.Config{
						IntegrationKey: "00000000000000000000000000000000",
					},
				},
			},
		},
		{
			Name:      "plivo",
			AlertType: alert.TypePlivo,
			AlertingConfig: &alerting.Config{
				Plivo: &plivo.AlertProvider{
					DefaultConfig: plivo.Config{
						AuthID:    "test-id",
						AuthToken: "test-token",
						From:      "test-from",
						To:        []string{"test-to"},
					},
				},
			},
		},
		{
			Name:      "pushover",
			AlertType: alert.TypePushover,
			AlertingConfig: &alerting.Config{
				Pushover: &pushover.AlertProvider{
					DefaultConfig: pushover.Config{
						ApplicationToken: "000000000000000000000000000000",
						UserKey:          "000000000000000000000000000000",
					},
				},
			},
		},
		{
			Name:      "signl4",
			AlertType: alert.TypeSIGNL4,
			AlertingConfig: &alerting.Config{
				SIGNL4: &signl4.AlertProvider{
					DefaultConfig: signl4.Config{
						TeamSecret: "test-secret",
					},
				},
			},
		},
		{
			Name:      "slack",
			AlertType: alert.TypeSlack,
			AlertingConfig: &alerting.Config{
				Slack: &slack.AlertProvider{
					DefaultConfig: slack.Config{
						WebhookURL: "https://example.com",
					},
				},
			},
		},
		{
			Name:      "teams",
			AlertType: alert.TypeTeams,
			AlertingConfig: &alerting.Config{
				Teams: &teams.AlertProvider{
					DefaultConfig: teams.Config{
						WebhookURL: "https://example.com",
					},
				},
			},
		},
		{
			Name:      "telegram",
			AlertType: alert.TypeTelegram,
			AlertingConfig: &alerting.Config{
				Telegram: &telegram.AlertProvider{
					DefaultConfig: telegram.Config{
						Token: "1",
						ID:    "2",
					},
				},
			},
		},
		{
			Name:      "twilio",
			AlertType: alert.TypeTwilio,
			AlertingConfig: &alerting.Config{
				Twilio: &twilio.AlertProvider{
					DefaultConfig: twilio.Config{
						SID:   "1",
						Token: "2",
						From:  "3",
						To:    "4",
					},
				},
			},
		},
		{
			Name:      "vonage",
			AlertType: alert.TypeVonage,
			AlertingConfig: &alerting.Config{
				Vonage: &vonage.AlertProvider{
					DefaultConfig: vonage.Config{
						APIKey:    "test-key",
						APISecret: "test-secret",
						From:      "test-from",
						To:        []string{"test-to"},
					},
				},
			},
		},
		{
			Name:      "zapier",
			AlertType: alert.TypeZapier,
			AlertingConfig: &alerting.Config{
				Zapier: &zapier.AlertProvider{
					DefaultConfig: zapier.Config{
						WebhookURL: "https://example.com",
					},
				},
			},
		},
		{
			Name:      "matrix",
			AlertType: alert.TypeMatrix,
			AlertingConfig: &alerting.Config{
				Matrix: &matrix.AlertProvider{
					DefaultConfig: matrix.Config{
						ServerURL:      "https://example.com",
						AccessToken:    "1",
						InternalRoomID: "!a:example.com",
					},
				},
			},
		},
		{
			Name:      "clickup",
			AlertType: alert.TypeClickUp,
			AlertingConfig: &alerting.Config{
				ClickUp: &clickup.AlertProvider{
					DefaultConfig: clickup.Config{
						ListID: "test-list-id",
						Token:  "test-token",
					},
				},
			},
		},
	}

	for _, scenario := range scenarios {
		t.Run(scenario.Name, func(t *testing.T) {
			ep := &endpoint.Endpoint{
				URL: "https://example.com",
				Alerts: []*alert.Alert{
					{
						Type:             scenario.AlertType,
						Enabled:          &enabled,
						FailureThreshold: 2,
						SuccessThreshold: 2,
						SendOnResolved:   &enabled,
						Triggered:        false,
					},
				},
			}
			_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "true")
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 1, 0, false, "")
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 2, 0, false, "The alert should have failed to trigger, because the alert provider is returning an error")
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 3, 0, false, "The alert should still not be triggered, because the alert provider is still returning an error")
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 4, 0, false, "The alert should still not be triggered, because the alert provider is still returning an error")
			_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "false")
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 5, 0, true, "The alert should've been triggered because the alert provider is no longer returning an error")
			HandleAlerting(ep, &endpoint.Result{Success: true}, scenario.AlertingConfig)
			verify(t, ep, 0, 1, true, "The alert should've still been triggered")
			_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "true")
			HandleAlerting(ep, &endpoint.Result{Success: true}, scenario.AlertingConfig)
			verify(t, ep, 0, 2, false, "The alert should've been resolved DESPITE THE ALERT PROVIDER RETURNING AN ERROR. See Alert.Triggered for further explanation.")
			_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "false")

			// Make sure that everything's working as expected after a rough patch
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 1, 0, false, "")
			HandleAlerting(ep, &endpoint.Result{Success: false}, scenario.AlertingConfig)
			verify(t, ep, 2, 0, true, "The alert should have triggered")
			HandleAlerting(ep, &endpoint.Result{Success: true}, scenario.AlertingConfig)
			verify(t, ep, 0, 1, true, "The alert should still be triggered")
			HandleAlerting(ep, &endpoint.Result{Success: true}, scenario.AlertingConfig)
			verify(t, ep, 0, 2, false, "The alert should have been resolved")
		})
	}

}

func TestHandleAlertingWithProviderThatOnlyReturnsErrorOnResolve(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:             alert.TypeCustom,
				Enabled:          &enabled,
				FailureThreshold: 1,
				SuccessThreshold: 1,
				SendOnResolved:   &enabled,
				Triggered:        false,
			},
		},
	}

	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, true, "")
	_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "true")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, false, "")
	_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "false")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, true, "")
	_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "true")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, false, "")
	_ = os.Setenv("MOCK_ALERT_PROVIDER_ERROR", "false")

	// Make sure that everything's working as expected after a rough patch
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, true, "")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 2, 0, true, "")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 1, false, "")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
	verify(t, ep, 0, 2, false, "")
}

func TestHandleAlertingWithMinimumReminderInterval(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:                    alert.TypeCustom,
				Enabled:                 &enabled,
				FailureThreshold:        2,
				SuccessThreshold:        3,
				SendOnResolved:          &enabled,
				Triggered:               false,
				MinimumReminderInterval: 5 * time.Minute,
			},
		},
	}

	verify(t, ep, 0, 0, false, "The alert shouldn't start triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 1, 0, false, "The alert shouldn't have triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 2, 0, true, "The alert should've triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 3, 0, true, "The alert should still be triggered")
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	verify(t, ep, 4, 0, true, "The alert should still be triggered")
	HandleAlerting(ep, &endpoint.Result{Success: true}, cfg.Alerting)
}

func verify(t *testing.T, ep *endpoint.Endpoint, expectedNumberOfFailuresInARow, expectedNumberOfSuccessInARow int, expectedTriggered bool, expectedTriggeredReason string) {
	if ep.NumberOfFailuresInARow != expectedNumberOfFailuresInARow {
		t.Errorf("endpoint.NumberOfFailuresInARow should've been %d, got %d", expectedNumberOfFailuresInARow, ep.NumberOfFailuresInARow)
	}
	if ep.NumberOfSuccessesInARow != expectedNumberOfSuccessInARow {
		t.Errorf("endpoint.NumberOfSuccessesInARow should've been %d, got %d", expectedNumberOfSuccessInARow, ep.NumberOfSuccessesInARow)
	}
	if ep.Alerts[0].Triggered != expectedTriggered {
		if len(expectedTriggeredReason) != 0 {
			t.Error(expectedTriggeredReason)
		} else {
			if expectedTriggered {
				t.Error("The alert should've been triggered")
			} else {
				t.Error("The alert shouldn't have been triggered")
			}
		}
	}
}

// TestHandleAlertingOnExternalEndpointConversionPreservesReminderInterval pins
// the external-endpoint flow, which runs alerting against a ToEndpoint() copy
// per heartbeat tick / pushed result (#1765). ToEndpoint shares the Alerts slice
// by reference, so each alert's own LastReminderSent clock sticks across ticks
// and minimum-reminder-interval keeps being honored without any sync-back.
func TestHandleAlertingOnExternalEndpointConversionPreservesReminderInterval(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
	enabled := true
	ee := &endpoint.ExternalEndpoint{
		Name:  "external",
		Group: "g",
		Alerts: []*alert.Alert{
			{
				Type:                    alert.TypeCustom,
				Enabled:                 &enabled,
				FailureThreshold:        1,
				MinimumReminderInterval: time.Hour,
			},
		},
	}

	// First evaluation triggers the initial alert and stamps the clock.
	converted := ee.ToEndpoint()
	HandleAlerting(converted, &endpoint.Result{Success: false}, cfg.Alerting)
	ee.NumberOfFailuresInARow = converted.NumberOfFailuresInARow

	if !ee.Alerts[0].Triggered {
		t.Fatal("the alert should have triggered")
	}
	if ee.Alerts[0].LastReminderSent.IsZero() {
		t.Fatal("the initial alert should have stamped LastReminderSent on the alert")
	}

	// A tick 30m later — below the 1h minimum-reminder-interval — must not
	// refresh the clock (no reminder sent).
	ee.Alerts[0].LastReminderSent = time.Now().Add(-30 * time.Minute)
	converted = ee.ToEndpoint()
	HandleAlerting(converted, &endpoint.Result{Success: false}, cfg.Alerting)
	if time.Since(ee.Alerts[0].LastReminderSent) < 25*time.Minute {
		t.Fatal("a reminder was sent before minimum-reminder-interval elapsed")
	}

	// A tick 2h later must send the reminder and refresh the clock.
	ee.Alerts[0].LastReminderSent = time.Now().Add(-2 * time.Hour)
	converted = ee.ToEndpoint()
	HandleAlerting(converted, &endpoint.Result{Success: false}, cfg.Alerting)
	if time.Since(ee.Alerts[0].LastReminderSent) > time.Minute {
		t.Fatal("the overdue reminder should have refreshed LastReminderSent")
	}
}

// reminderTestConfig builds the alerting config used by the reminder/throttling tests below.
func reminderTestConfig() *config.Config {
	return &config.Config{
		Alerting: &alerting.Config{
			Custom: &custom.AlertProvider{
				DefaultConfig: custom.Config{
					URL:    "https://twin.sh/health",
					Method: "GET",
				},
			},
		},
	}
}

// TestHandleAlertingKeepsReminderCadencePerAlert ensures two alerts on the same endpoint each throttle
// against their own LastReminderSent clock (#1765). An alert whose clock is fresh must not be dragged
// along by another alert sending a reminder, and the two clocks must not collapse into a single value.
func TestHandleAlertingKeepsReminderCadencePerAlert(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := reminderTestConfig()
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{
				Type:                    alert.TypeCustom,
				Enabled:                 &enabled,
				FailureThreshold:        3,
				MinimumReminderInterval: time.Hour,
				Triggered:               true,
				NumberOfFailuresInARow:  5,
				LastReminderSent:        time.Now(), // fresh: not due for a reminder
			},
			{
				Type:                    alert.TypeCustom,
				Enabled:                 &enabled,
				FailureThreshold:        10,
				MinimumReminderInterval: time.Hour,
				Triggered:               true,
				NumberOfFailuresInARow:  12,
				LastReminderSent:        time.Now().Add(-2 * time.Hour), // overdue
			},
		},
	}
	freshClock := ep.Alerts[0].LastReminderSent
	overdueClock := ep.Alerts[1].LastReminderSent

	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)

	// The fresh alert must not have sent a reminder and must keep its own clock.
	if time.Since(ep.Alerts[0].LastReminderSent) > time.Minute {
		t.Fatal("the alert with a fresh reminder clock should not have sent a reminder")
	}
	if !ep.Alerts[0].LastReminderSent.Equal(freshClock) {
		t.Fatal("the fresh alert's LastReminderSent must not be overwritten by the other alert")
	}
	// The overdue alert must have sent a reminder and refreshed only its own clock.
	if time.Since(ep.Alerts[1].LastReminderSent) > time.Minute {
		t.Fatal("the overdue alert should have sent a reminder")
	}
	if ep.Alerts[1].LastReminderSent.Equal(overdueClock) {
		t.Fatal("the overdue alert's LastReminderSent should have been refreshed")
	}
	if ep.Alerts[0].LastReminderSent.Equal(ep.Alerts[1].LastReminderSent) {
		t.Fatal("the two alerts must keep independent reminder clocks")
	}
}

// TestHandleAlertingResumesReminderCadenceAfterRestart simulates the post-restart state described in
// #1765: the alert is restored with its persisted LastReminderSent. A failure landing only ~1 minute after
// the restart (but under the reminder interval relative to the last sent notification) must NOT re-send,
// while a failure after the interval elapses must send exactly one reminder — no reset to zero and no
// forced wait until the next full cycle.
func TestHandleAlertingResumesReminderCadenceAfterRestart(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := reminderTestConfig()
	enabled := true

	// Restart at 03:41; the last reminder was persisted at 03:12 (29m ago, hourly interval).
	ep := &endpoint.Endpoint{
		URL:                     "https://example.com",
		NumberOfFailuresInARow:  12,
		NumberOfSuccessesInARow: 0,
		Alerts: []*alert.Alert{
			{
				Type:                    alert.TypeCustom,
				Enabled:                 &enabled,
				FailureThreshold:        10,
				MinimumReminderInterval: time.Hour,
				Triggered:               true,
				NumberOfFailuresInARow:  12,
				LastReminderSent:        time.Now().Add(-29 * time.Minute),
			},
		},
	}
	restoredClock := ep.Alerts[0].LastReminderSent

	// First post-restart failure, only ~29m after the last reminder: nothing should be sent and the
	// persisted clock must be preserved rather than reset.
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	if !ep.Alerts[0].LastReminderSent.Equal(restoredClock) {
		t.Fatal("a failure inside the reminder interval must not reset the persisted reminder clock")
	}

	// Once the interval has elapsed relative to the persisted clock, the reminder goes out immediately.
	ep.Alerts[0].LastReminderSent = time.Now().Add(-time.Hour)
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	if time.Since(ep.Alerts[0].LastReminderSent) > time.Minute {
		t.Fatal("an overdue reminder should be sent on the first failure after restart, not deferred a full cycle")
	}

	// A subsequent failure inside the interval must not send another reminder.
	clockAfterReminder := ep.Alerts[0].LastReminderSent
	HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	if !ep.Alerts[0].LastReminderSent.Equal(clockAfterReminder) {
		t.Fatal("failures inside the reminder interval must not produce a notification")
	}
}

// TestHandleAlertingTracksFailureCountPerAlert ensures two alerts with different FailureThreshold values
// accumulate failures independently. In particular, the higher-threshold alert must not be short-circuited
// by the lower-threshold alert's state, which previously happened because the counter was endpoint-wide.
func TestHandleAlertingTracksFailureCountPerAlert(t *testing.T) {
	_ = os.Setenv("MOCK_ALERT_PROVIDER", "true")
	defer os.Clearenv()

	cfg := reminderTestConfig()
	enabled := true
	ep := &endpoint.Endpoint{
		URL: "https://example.com",
		Alerts: []*alert.Alert{
			{Type: alert.TypeCustom, Enabled: &enabled, FailureThreshold: 3},
			{Type: alert.TypeCustom, Enabled: &enabled, FailureThreshold: 10},
		},
	}
	for i := 0; i < 5; i++ {
		HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	}
	if ep.Alerts[0].NumberOfFailuresInARow != 5 || ep.Alerts[1].NumberOfFailuresInARow != 5 {
		t.Fatalf("expected both alerts to count 5 failures, got %d and %d",
			ep.Alerts[0].NumberOfFailuresInARow, ep.Alerts[1].NumberOfFailuresInARow)
	}
	if !ep.Alerts[0].Triggered {
		t.Fatal("the threshold-3 alert should have triggered")
	}
	if ep.Alerts[1].Triggered {
		t.Fatal("the threshold-10 alert must not trigger after only 5 failures")
	}
	// Drive failures up to the higher threshold; the threshold-10 alert must eventually trigger on its own.
	for i := 0; i < 5; i++ {
		HandleAlerting(ep, &endpoint.Result{Success: false}, cfg.Alerting)
	}
	if ep.Alerts[1].NumberOfFailuresInARow != 10 {
		t.Fatalf("expected the threshold-10 alert to reach 10 failures, got %d", ep.Alerts[1].NumberOfFailuresInARow)
	}
	if !ep.Alerts[1].Triggered {
		t.Fatal("the threshold-10 alert should trigger once its own threshold is reached")
	}
}
