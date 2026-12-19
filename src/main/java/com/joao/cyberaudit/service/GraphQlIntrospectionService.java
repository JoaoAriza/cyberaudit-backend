package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.GraphQlIntrospectionFinding;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class GraphQlIntrospectionService {

    /**
     * Query minima de introspection — retorna todos os tipos do schema.
     * Usada para confirmar se introspection esta habilitada em producao.
     */
    private static final String INTROSPECTION_QUERY =
            "{\"query\":\"{__schema{types{name}}}\"}";

    /** Paths comuns de endpoints GraphQL */
    private static final List<String> GRAPHQL_PATHS = List.of(
            "/graphql",
            "/api/graphql",
            "/v1/graphql",
            "/graphql/v1",
            "/graphql/v2",
            "/api/v1/graphql",
            "/api/v2/graphql",
            "/query",
            "/api/query",
            "/gql",
            "/api/gql"
    );

    /**
     * Marcadores de que uma UI interativa de GraphQL está RODANDO nesta página.
     *
     * Eram os nomes das ferramentas em texto puro — "graphiql", "graphql playground".
     * Mas citar o nome não é servir a ferramenta: github.com/graphql é o perfil da
     * organização GraphQL, e a palavra "graphiql" aparece 14 vezes ali (é o nome de um
     * dos repositórios). O endpoint foi reportado como playground exposto, HIGH, -8.
     *
     * Agora cada marcador é um ASSET que a UI carrega ou o NÓ DO DOM em que ela monta —
     * coisas que só existem na página onde a ferramenta de fato roda.
     */
    private static final List<String> PLAYGROUND_MARKERS = List.of(
            // GraphiQL: monta em <div id="graphiql"> e carrega seus próprios assets.
            "id=\"graphiql\"", "id='graphiql'",
            "graphiql.min.js", "graphiql.min.css", "graphiql/graphiql.css",
            "rendergraphiql", "graphiql.createfetcher",
            // GraphQL Playground: bundle e ponto de montagem próprios.
            "graphql-playground-react", "graphqlplayground",
            // Voyager e Altair.
            "graphql-voyager", "altair-graphql", "altair.js"
    );

    /**
     * Marcador de UI interativa no corpo, ou null.
     *
     * Só considera HTML: uma resposta JSON é a API respondendo, não a interface.
     * Método à parte, e visível ao pacote, para o teste poder exercitar a decisão sem
     * rede — o {@code ScannerHttp} valida no SsrfGuard e recusa localhost, então um
     * servidor de teste local nunca chega a ser consultado por este serviço.
     */
    String playgroundMarker(String bodyLower, String contentType) {
        if (!contentType.contains("text/html") && !bodyLower.contains("<!doctype html")) return null;

        return PLAYGROUND_MARKERS.stream()
                .filter(bodyLower::contains)
                .findFirst()
                .orElse(null);
    }

    /**
     * A introspection foi realmente ATENDIDA — schema devolvido — ou só existe um
     * endpoint que respondeu?
     *
     * É a pergunta que separa um achado de uma porta inofensiva. Um {@code /graphql}
     * com introspection desligada existe e responde — devolve
     * {@code {"errors":[{"message":"No query string was present"}]}} ou um 400 —, mas
     * não expõe nada. Reportá-lo seria acusar o alvo BEM configurado.
     *
     * Três exigências, todas necessárias:
     * <ul>
     *   <li><b>200</b>. Erro, 400, 401 ou 403 não é schema exposto — é o servidor
     *       recusando, que é o comportamento desejado.</li>
     *   <li><b>Cara de JSON</b>. HTML é a UI (tratada no {@link #playgroundMarker}),
     *       não a API respondendo.</li>
     *   <li><b>As CHAVES {@code "__schema"} e {@code "types"} entre aspas</b>, e não a
     *       palavra solta. É o que distingue o schema DEVOLVIDO de um erro que só CITA
     *       a palavra: o Apollo, com introspection desligada, responde
     *       {@code {"errors":[{"message":"...the query contained __schema or __type..."}]}}
     *       — menciona {@code __schema} sem aspas de chave, e não pode contar como
     *       schema exposto.</li>
     * </ul>
     *
     * Visível ao pacote, como o {@link #playgroundMarker}, para o teste exercitar a
     * decisão sem rede.
     */
    boolean introspectionConfirmed(int status, String contentType, String bodyLower) {
        if (status != 200) return false;

        boolean pareceJson = contentType.contains("application/json")
                || bodyLower.trim().startsWith("{");
        if (!pareceJson) return false;

        return bodyLower.contains("\"__schema\"") && bodyLower.contains("\"types\"");
    }

    private static final Pattern TYPE_COUNT_PATTERN =
            Pattern.compile("\"name\"\\s*:", Pattern.CASE_INSENSITIVE);

    private final MessageCatalog catalog;

    public GraphQlIntrospectionService(MessageCatalog catalog) {
        this.catalog = catalog;
    }

    private final HttpClient client = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)  // redirects seguidos por ScannerHttp.sendFollowingSafely (revalida cada hop)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    /**
     * Procura um endpoint GraphQL com introspection ou interface aberta.
     *
     * {@code null} = não verificado: nada foi achado e algum pedido ficou sem resposta.
     * Ver {@link Sondagem}.
     */
    public List<GraphQlIntrospectionFinding> scan(String baseUrl) {
        String base = extractBase(baseUrl);
        if (base == null) return List.of();

        Sondagem<GraphQlIntrospectionFinding> sondagem = new Sondagem<>();
        for (String path : GRAPHQL_PATHS) {
            sondagem.registra(probe(base, path, sondagem));
            // Encontrou GraphQL — nao precisa testar outros paths
            // (o endpoint real ja foi confirmado, evita duplicatas)
            if (sondagem.achou()) break;
        }
        return sondagem.veredito();
    }

    private GraphQlIntrospectionFinding probe(String base, String path, Sondagem<?> sondagem) {
        String url = base + path;

        // Passo 1: verificar se e um endpoint GraphQL e se aceita introspection
        boolean introspectionEnabled = false;
        int     typeCount            = -1;
        String  introspectionEvidence = null;

        try {
            HttpRequest introspectionReq = HttpRequest.newBuilder(URI.create(url))
                    .POST(HttpRequest.BodyPublishers.ofString(INTROSPECTION_QUERY))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", ScannerHttp.USER_AGENT)
                    .header("Accept", "application/json")
                    .build();

            HttpResponse<String> resp = ScannerHttp.sendFollowingSafely(client, 
                    introspectionReq, ScannerHttp.limitedString());

            String body        = resp.body() == null ? "" : resp.body();
            String lower       = body.toLowerCase(Locale.ROOT);
            String contentType = resp.headers()
                    .firstValue("content-type").orElse("").toLowerCase(Locale.ROOT);

            // Confirma: schema DEVOLVIDO na resposta, não apenas endpoint presente.
            if (introspectionConfirmed(resp.statusCode(), contentType, lower)) {

                introspectionEnabled  = true;
                typeCount             = countTypes(body);
                // Extrai um snippet limitado como evidencia
                int idx = lower.indexOf("\"__schema\"");
                introspectionEvidence = body.substring(idx, Math.min(idx + 80, body.length()))
                        .replaceAll("[\\r\\n\\t]+", " ").trim() + "...";
            }
        } catch (Exception e) {
            sondagem.falhou(e);
        }

        // Passo 2: verificar se ha interface interativa (GraphiQL / Playground)
        // via GET para o mesmo endpoint — essas UIs servem HTML quando chamadas sem JSON
        boolean playgroundExposed  = false;
        String  playgroundEvidence = null;

        try {
            HttpRequest getReq = HttpRequest.newBuilder(URI.create(url))
                    .GET()
                    .timeout(Duration.ofSeconds(6))
                    .header("User-Agent", ScannerHttp.USER_AGENT)
                    .header("Accept", "text/html,application/xhtml+xml,*/*")
                    .build();

            HttpResponse<String> getResp = ScannerHttp.sendFollowingSafely(client, 
                    getReq, ScannerHttp.limitedString());

            if (getResp.statusCode() == 200) {
                String getBody  = getResp.body() == null ? "" : getResp.body();
                String getLower = getBody.toLowerCase(Locale.ROOT);
                String ct       = getResp.headers()
                        .firstValue("content-type").orElse("").toLowerCase(Locale.ROOT);

                String marker = playgroundMarker(getLower, ct);
                if (marker != null) {
                    playgroundExposed  = true;
                    playgroundEvidence = catalog.evidence("GRAPHQL_UI_MARKER", marker);
                }
            }
        } catch (Exception e) {
            sondagem.falhou(e);
        }

        // Nao reportar se nada foi encontrado
        if (!introspectionEnabled && !playgroundExposed) return null;

        String severity = resolveSeverity(introspectionEnabled, playgroundExposed);
        String evidence = buildEvidence(introspectionEnabled, playgroundExposed,
                introspectionEvidence, playgroundEvidence, typeCount);

        return GraphQlIntrospectionFinding.builder()
                .endpoint(path)
                .introspectionEnabled(introspectionEnabled)
                .playgroundExposed(playgroundExposed)
                .typeCount(typeCount)
                .severity(severity)
                .evidence(evidence)
                .build();
    }

    /**
     * Conta o numero de tipos no schema contando ocorrencias de "name":
     * em objetos dentro de "types". Heuristico mas suficientemente preciso.
     */
    private int countTypes(String body) {
        try {
            int schemaIdx = body.indexOf("\"__schema\"");
            if (schemaIdx < 0) return -1;
            String schemaSection = body.substring(schemaIdx);
            Matcher m = TYPE_COUNT_PATTERN.matcher(schemaSection);
            int count = 0;
            while (m.find()) count++;
            return count;
        } catch (Exception e) {
            return -1;
        }
    }

    private String resolveSeverity(boolean introspection, boolean playground) {
        if (playground)    return "HIGH";    // UI interativa = maior superficie
        if (introspection) return "MEDIUM";  // Schema exposto mas so via API
        return "LOW";
    }

    private String buildEvidence(boolean introspection, boolean playground,
                                  String introspEv, String playgroundEv, int typeCount) {
        List<String> parts = new ArrayList<>();
        if (introspection) {
            parts.add(typeCount > 0 ? catalog.evidence("GRAPHQL_INTROSPECTION_TYPES", typeCount)
                                    : catalog.evidence("GRAPHQL_INTROSPECTION"));
            if (introspEv != null) parts.add(introspEv);
        }
        if (playground && playgroundEv != null) parts.add(playgroundEv);
        return String.join(" | ", parts);
    }

    private String extractBase(String url) {
        try {
            URI uri  = URI.create(url);
            int port = uri.getPort();
            if (port > 0 && port != 80 && port != 443)
                return uri.getScheme() + "://" + uri.getHost() + ":" + port;
            return uri.getScheme() + "://" + uri.getHost();
        } catch (Exception e) { return null; }
    }
}
