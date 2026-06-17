package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"opa-auth-service/internal/auth"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	policyPath := "policy/auth.rego"

	// Инициализация OPA Authorizer
	authorizer, err := auth.NewAuthorizer(ctx, policyPath)
	if err != nil {
		log.Fatalf("Не удалось инициализировать authorizer: %v", err)
	}

	// Middleware
	authMiddleware := auth.NewAuthMiddleware(authorizer)

	// Роутер
	mux := http.NewServeMux()

	// Защищенный эндпоинт
	mux.Handle("/resource", authMiddleware.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "Доступ к защищенному ресурсу разрешен!"})
	})))

	// Незащищенный эндпоинт
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	// Горячая перезагрузка политики из файла
	// В реальном продакшн приложении мы могли бы использовать fsnotify для отслеживания файла.
	// Для этой демонстрации мы запустим простую горутину, которая перезагружает политику каждые 30 секунд.
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				log.Println("Перезагрузка политики...")
				if err := authorizer.ReloadAuthorizer(ctx, policyPath); err != nil {
					log.Printf("Не удалось перезагрузить политику: %v", err)
				} else {
					log.Println("Политика успешно перезагружена")
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	server := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}

	// Грациозное завершение работы
	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan
		log.Println("Завершение работы сервера...")
		cancel()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Fatalf("Ошибка при завершении работы сервера: %v", err)
		}
	}()

	log.Println("Запуск сервера на :8080")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Ошибка сервера: %v", err)
	}
	log.Println("Сервер остановлен")
}
