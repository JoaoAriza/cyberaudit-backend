package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.CorsResult;
import org.springframework.stereotype.Service;

import java.util.Map;

@Service
public class CorsAnalyzerService {

    private static final String PROBE_ORIGIN = "https://evil-probe.cyberaudit.io";

    private final HttpFetchService httpFetchService;
    private final MessageCatalog   catalog;

    public CorsAnalyzerService(HttpFetchService httpFetchService, MessageCatalog catalog) {
        this.httpFetchService = httpFetchService;
        this.catalog          = catalog;
    }

    /**
     * Testa a política de CORS com uma origem desconhecida e com a origem {@code null}.
     *
     * {@code tested} sai false quando nenhum problema foi achado e um dos dois pedidos
     * ficou sem resposta. Problema achado em um deles vale, mesmo com o outro sem
     * resposta: é a mesma regra do {@link Sondagem}.
     */
    public CorsResult analyze(String url) {
        Map<String, String> headers     = Map.of();
        Map<String, String> nullHeaders = Map.of();
        Exception semResposta = null;
        try {
            headers = httpFetchService.fetchWithOrigin(url, PROBE_ORIGIN);
        } catch (Exception e) {
            semResposta = e;
        }
        try {
            nullHeaders = httpFetchService.fetchWithOrigin(url, "null");
        } catch (Exception e) {
            semResposta = e;
        }

        String acao = headers.getOrDefault("access-control-allow-origin", "");
        String acac = headers.getOrDefault("access-control-allow-credentials", "");

        boolean wildcard     = acao.equals("*");
        boolean reflects     = acao.equalsIgnoreCase(PROBE_ORIGIN);
        boolean credentials  = acac.equalsIgnoreCase("true");
        boolean nullAccepted = nullHeaders
                .getOrDefault("access-control-allow-origin", "")
                .equalsIgnoreCase("null");

        CorsResult resultado = new CorsResult(
                true,
                acao.isBlank() ? "NOT_SET" : acao,
                wildcard, reflects, credentials, nullAccepted,
                buildMessage(wildcard, reflects, credentials, nullAccepted, acao)
        );
        if (semResposta != null && !resultado.temProblema()) {
            return new CorsResult(false, "NOT_TESTED", false, false, false, false,
                    catalog.desc("CORS_PROBE_FALHOU", semResposta.getMessage()));
        }
        return resultado;
    }

    /**
     * O veredito do CORS, no idioma do laudo.
     *
     * Este texto aparece no card do módulo (e como "Assessment" no PDF, que é
     * monolíngue em inglês) — enquanto era literal, saía em português nos dois.
     */
    private String buildMessage(boolean wildcard, boolean reflects, boolean credentials,
                                boolean nullAccepted, String acao) {
        if (reflects && credentials)
            return catalog.desc("CORS_REFLECTION_CREDENTIALS");
        if (reflects)
            return catalog.desc("CORS_REFLECTION");
        if (wildcard && credentials)
            return catalog.desc("CORS_WILDCARD_CREDENTIALS");
        if (nullAccepted)
            return catalog.desc("CORS_NULL_ORIGIN");
        if (wildcard)
            return catalog.desc("CORS_ABERTO_SEM_CREDENCIAIS");
        if (acao.isBlank() || "NOT_SET".equals(acao))
            return catalog.desc("CORS_AUSENTE");
        return catalog.desc("CORS_ORIGEM_ESPECIFICA", acao);
    }
}