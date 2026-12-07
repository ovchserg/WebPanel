package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

type managedService struct {
	Unit, Name  string
	ConfigCheck []string
}

var managedServices = []managedService{
	{"apache2.service", "Apache", []string{"apache2ctl", "configtest"}},
	{"php7.4-fpm.service", "PHP-FPM 7.4", []string{"php-fpm7.4", "-t"}},
	{"php8.5-fpm.service", "PHP-FPM 8.5", []string{"php-fpm8.5", "-t"}},
	{"mysql.service", "MySQL", nil},
}

func availableServices() []managedService {
	if !mixedWebServers() {
		return managedServices
	}
	return append(slices.Clone(managedServices), managedService{"nginx.service", "Nginx", []string{"nginx", "-t"}})
}

type serviceStatus struct {
	Unit, Name, Status, Action string
}

func serviceStatuses() []serviceStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	services := availableServices()
	statuses := make([]serviceStatus, 0, len(services))
	for _, service := range services {
		status := serviceStatus{Unit: service.Unit, Name: service.Name, Status: "Статус недоступен"}
		output, err := run(ctx, "systemctl", []string{"show", "--property=ActiveState", "--value", service.Unit}, nil, nil)
		if err == nil {
			switch strings.TrimSpace(string(output)) {
			case "active":
				status.Status, status.Action = "Работает", "reload"
				if service.Unit == "mysql.service" {
					status.Action = "restart"
				}
			case "inactive":
				status.Status, status.Action = "Остановлена", "start"
			case "failed":
				status.Status, status.Action = "Сбой", "start"
			case "activating":
				status.Status = "Запускается"
			case "deactivating":
				status.Status = "Останавливается"
			case "reloading":
				status.Status = "Перечитывает настройки"
			}
		}
		statuses = append(statuses, status)
	}
	return statuses
}

func manageService(unit, operation string, confirmed bool) (string, error) {
	for _, service := range availableServices() {
		if service.Unit != unit {
			continue
		}
		switch operation {
		case "start":
		case "reload":
			if len(service.ConfigCheck) == 0 {
				return "", fmt.Errorf("перечитывание настроек для этой службы недоступно")
			}
		case "restart":
			if unit != "mysql.service" {
				return "", fmt.Errorf("перезапуск для этой службы недоступен")
			}
			if !confirmed {
				return "", fmt.Errorf("перезапуск MySQL требует подтверждения")
			}
		default:
			return "", fmt.Errorf("операция со службой недоступна")
		}
		return applyServiceOperation(service, operation)
	}
	return "", fmt.Errorf("служба недоступна в Webpanel")
}

func applyServiceOperation(service managedService, operation string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if len(service.ConfigCheck) > 0 {
		if _, err := run(ctx, service.ConfigCheck[0], service.ConfigCheck[1:], nil, nil); err != nil {
			return "", fmt.Errorf("%s · ошибка проверки конфигурации: %w", service.Name, err)
		}
	}
	if _, err := run(ctx, "systemctl", []string{operation, service.Unit}, nil, nil); err != nil {
		return "", fmt.Errorf("%s · %w", service.Name, err)
	}
	if _, err := run(ctx, "systemctl", []string{"is-active", "--quiet", service.Unit}, nil, nil); err != nil {
		return "", fmt.Errorf("%s · служба не перешла в рабочее состояние", service.Name)
	}
	switch operation {
	case "reload":
		return service.Name + " · настройки перечитаны", nil
	case "restart":
		return service.Name + " · служба перезапущена", nil
	default:
		return service.Name + " · служба запущена", nil
	}
}
