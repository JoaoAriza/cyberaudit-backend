package com.joao.cyberaudit.model;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter @Setter @AllArgsConstructor @NoArgsConstructor
public class CorsResult {
    private boolean tested;
    private String allowOriginValue;
    private boolean wildcardOrigin;
    private boolean reflectsOrigin;
    private boolean isCredentialsAllowed;
    private boolean nullOriginAccepted;
    private String message;

    /**
     * O CORS deste alvo é um achado? A regra é uma só, para a nota, a conformidade e os laudos.
     *
     * {@code *} sem credenciais não é: o navegador não deixa ler resposta de pedido com login,
     * e o que sobra já é público. Credenciais com uma origem fixa também não: é o uso certo.
     *
     * O nome não começa com {@code is} nem {@code get} de propósito: não vira campo do JSON.
     */
    public boolean temProblema() {
        return reflectsOrigin || (wildcardOrigin && isCredentialsAllowed) || nullOriginAccepted;
    }
}
