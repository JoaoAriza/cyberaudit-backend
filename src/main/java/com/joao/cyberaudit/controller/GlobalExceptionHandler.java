package com.joao.cyberaudit.controller;

import com.joao.cyberaudit.exception.DomainBlockedException;
import com.joao.cyberaudit.exception.DomainOwnershipRequiredException;
import com.joao.cyberaudit.exception.GuestDailyLimitException;
import com.joao.cyberaudit.exception.OwnershipNotVerifiedException;
import com.joao.cyberaudit.exception.ScanCapacityException;
import com.joao.cyberaudit.exception.TargetUnreachableException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

    /**
     * O tipo vai explícito porque sem ele o Spring negocia pelo Accept: quem pedia um PDF
     * (`Accept: application/pdf`) e era recusado recebia 406 no lugar do motivo.
     */
    static ResponseEntity.BodyBuilder json(HttpStatusCode status) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON);
    }

    @ExceptionHandler(DomainBlockedException.class)
    public ResponseEntity<Map<String, Object>> handleBlocked(DomainBlockedException ex) {
        return json(HttpStatus.FORBIDDEN).body(Map.of(
                "error",     "DOMAIN_BLOCKED",
                "message",   ex.getMessage(),
                "timestamp", LocalDateTime.now().toString()
        ));
    }

    @ExceptionHandler(OwnershipNotVerifiedException.class)
    public ResponseEntity<Map<String, Object>> handleOwnership(
            OwnershipNotVerifiedException ex) {
        return json(HttpStatus.FORBIDDEN).body(Map.of(
                "error",     "OWNERSHIP_REQUIRED",
                "message",   ex.getMessage(),
                // Nem sempre é o host pedido: pode ser o de chegada de um redirecionamento.
                "host",      ex.getHost(),
                "timestamp", LocalDateTime.now().toString()
        ));
    }

    /**
     * Distinto de OWNERSHIP_REQUIRED (checagem ao vivo do arquivo, ver
     * {@link OwnershipNotVerifiedException}): este código diz ao cliente que o
     * remédio é cadastrar+verificar o domínio na conta (POST /domains, depois
     * POST /domains/{id}/verify) — reconferir o arquivo sozinho não desbloqueia
     * o scan, porque quem trava aqui é o cadastro, não o arquivo.
     */
    @ExceptionHandler(DomainOwnershipRequiredException.class)
    public ResponseEntity<Map<String, Object>> handleDomainOwnership(
            DomainOwnershipRequiredException ex) {
        return json(HttpStatus.FORBIDDEN).body(Map.of(
                "error",     "ACCOUNT_DOMAIN_NOT_VERIFIED",
                "message",   ex.getMessage(),
                "host",      ex.getHost(),
                "timestamp", LocalDateTime.now().toString()
        ));
    }

    @ExceptionHandler(GuestDailyLimitException.class)
    public ResponseEntity<Map<String, Object>> handleGuestLimit(GuestDailyLimitException ex) {
        return json(HttpStatus.TOO_MANY_REQUESTS).body(Map.of(
                "error",          "DAILY_LIMIT_REACHED",
                "message",        "Limite de " + ex.getDailyLimit() + " scans diários atingido.",
                "remainingScans", 0,
                "resetsAt",       ex.getResetsAt().toString(),
                "upgrade",        "Para acesso ilimitado, solicite um convite ao administrador."
        ));
    }

    @ExceptionHandler(ScanCapacityException.class)
    public ResponseEntity<Map<String, Object>> handleCapacity(ScanCapacityException ex) {
        return json(HttpStatus.SERVICE_UNAVAILABLE)
                .header("Retry-After", "30")
                .body(Map.of(
                        "error",     "SCAN_CAPACITY",
                        "message",   ex.getMessage(),
                        "timestamp", LocalDateTime.now().toString()
                ));
    }

    /**
     * O detalhe do SMTP (host, usuário, motivo da recusa) fica só no log do
     * servidor — para quem está na tela de login, isso não ajuda e ainda descreve
     * a nossa infraestrutura. A mensagem aqui diz o que fazer, não o que quebrou.
     */
    @ExceptionHandler(com.joao.cyberaudit.exception.EmailDeliveryException.class)
    public ResponseEntity<Map<String, Object>> handleEmailDelivery(
            com.joao.cyberaudit.exception.EmailDeliveryException ex) {
        System.err.println("[EmailDelivery] " + ex.getMessage());
        return json(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of(
                "error",     "EMAIL_DELIVERY_FAILED",
                "message",   "Não foi possível enviar o código por e-mail. "
                           + "Use o app autenticador, se estiver configurado, "
                           + "ou contate o suporte.",
                "timestamp", LocalDateTime.now().toString()
        ));
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, Object>> handleResponseStatus(
            ResponseStatusException ex) {
        return json(ex.getStatusCode()).body(Map.of(
                "error",   ex.getStatusCode().toString(),
                "message", ex.getReason() != null ? ex.getReason() : "Erro interno"
        ));
    }

    /**
     * Alvo que não existe ou não aceitou conexão (BUG-16): 422, sem laudo. O {@code error}
     * diz qual dos dois ({@code TARGET_NOT_FOUND} ou {@code TARGET_UNREACHABLE}), e a tela
     * mostra o aviso de domínio inacessível pelos dois.
     */
    @ExceptionHandler(TargetUnreachableException.class)
    public ResponseEntity<Map<String, Object>> handleTargetUnreachable(TargetUnreachableException ex) {
        return json(HttpStatus.UNPROCESSABLE_ENTITY).body(Map.of(
                "error",     ex.getCodigo(),
                "message",   ex.getMessage(),
                "host",      ex.getHost(),
                "timestamp", LocalDateTime.now().toString()
        ));
    }

    @ExceptionHandler(java.net.UnknownHostException.class)
    public ResponseEntity<Map<String, Object>> handleUnknownHost(java.net.UnknownHostException ex) {
        return json(HttpStatus.BAD_REQUEST).body(Map.of(
                "error",   "UNKNOWN_HOST",
                "message", "Domínio não encontrado: " + ex.getMessage()
        ));
    }

    @ExceptionHandler(java.net.ConnectException.class)
    public ResponseEntity<Map<String, Object>> handleConnectException(java.net.ConnectException ex) {
        return json(HttpStatus.BAD_REQUEST).body(Map.of(
                "error",   "CONNECTION_FAILED",
                "message", "Não foi possível conectar ao host: " + ex.getMessage()
        ));
    }

    @ExceptionHandler(java.net.SocketTimeoutException.class)
    public ResponseEntity<Map<String, Object>> handleTimeout(java.net.SocketTimeoutException ex) {
        return json(HttpStatus.BAD_REQUEST).body(Map.of(
                "error",   "CONNECTION_TIMEOUT",
                "message", "Tempo de conexão esgotado. O host pode estar offline ou inacessível."
        ));
    }
}