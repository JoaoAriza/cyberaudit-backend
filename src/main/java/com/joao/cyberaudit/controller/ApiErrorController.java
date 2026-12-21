package com.joao.cyberaudit.controller;

import com.joao.cyberaudit.service.MessageCatalog;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.web.servlet.error.ErrorController;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Resposta dos erros que ninguém tratou (BUG-28, cyberaudit-qa).
 *
 * O que o {@link GlobalExceptionHandler} não conhece vai para {@code /error}: JSON
 * quebrado, método errado, papel sem acesso, exceção num filtro, banco fora do ar. Antes
 * essa rota pedia login e o despacho não carrega a sessão, então tudo saía 401
 * "Autenticação necessária" e o Frontend deslogava quem estava usando.
 *
 * Aqui sai o status verdadeiro, no formato {@code error} + {@code message} das outras
 * respostas. A mensagem depende só do status: o detalhe fica no log do servidor, e o
 * caminho pedido não é repetido.
 */
@RestController
public class ApiErrorController implements ErrorController {

    private final MessageCatalog catalog;

    public ApiErrorController(MessageCatalog catalog) {
        this.catalog = catalog;
    }

    @RequestMapping("${server.error.path:/error}")
    public ResponseEntity<Map<String, Object>> erro(HttpServletRequest request) {
        HttpStatus status = statusDe(request);
        return GlobalExceptionHandler.json(status).body(Map.of(
                "error",   status.toString(),
                "message", catalog.erro(chaveDe(status))
        ));
    }

    /** Sem o atributo, alguém pediu /error direto: não é erro nenhum, é rota que não existe. */
    private static HttpStatus statusDe(HttpServletRequest request) {
        if (!(request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) instanceof Integer codigo)) {
            return HttpStatus.NOT_FOUND;
        }
        HttpStatus status = HttpStatus.resolve(codigo);
        return status != null ? status : HttpStatus.INTERNAL_SERVER_ERROR;
    }

    private static String chaveDe(HttpStatus status) {
        return switch (status) {
            case FORBIDDEN              -> "SEM_PERMISSAO";
            case NOT_FOUND              -> "NAO_ENCONTRADO";
            case METHOD_NOT_ALLOWED     -> "METODO_NAO_PERMITIDO";
            case NOT_ACCEPTABLE,
                 UNSUPPORTED_MEDIA_TYPE -> "FORMATO_NAO_SUPORTADO";
            default -> status.is4xxClientError() ? "PEDIDO_INVALIDO" : "ERRO_INTERNO";
        };
    }
}
