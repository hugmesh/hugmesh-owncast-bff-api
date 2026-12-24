package net.hugmesh.owncastbff.live;

import net.hugmesh.commons.web.ApiException;
import net.hugmesh.owncastbff.access.OwncastBroadcastGuard;
import net.hugmesh.owncastbff.config.SecurityConfig;
import net.hugmesh.owncastbff.web.ApiExceptionHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/** Who may go live, and that a ban cuts a running stream. */
@WebFluxTest(controllers = LiveBroadcastController.class)
@Import({SecurityConfig.class, ApiExceptionHandler.class})
class LiveBroadcastControllerTest {

    @Autowired ApplicationContext context;
    @MockitoBean LiveBroadcastRelay relay;
    @MockitoBean OwncastBroadcastGuard guard;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    private WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    private WebTestClient as(String... roles) {
        return web.mutateWith(mockJwt().jwt(j -> j.subject("alice")).authorities(
                java.util.Arrays.stream(roles).map(SimpleGrantedAuthority::new)
                        .toArray(SimpleGrantedAuthority[]::new)));
    }

    private WebTestClient.ResponseSpec piece(int size) {
        return as("ROLE_OWNCAST").post().uri("/bff/owncast/user/broadcast/id-1/pieces/3")
                .contentType(MediaType.APPLICATION_OCTET_STREAM).bodyValue(new byte[size]).exchange();
    }

    @Test
    void withoutTheRole_nothing() {
        as("ROLE_USER").post().uri("/bff/owncast/user/broadcast").exchange().expectStatus().isForbidden();
        as("ROLE_USER").get().uri("/bff/owncast/user/broadcast").exchange().expectStatus().isForbidden();
        verifyNoInteractions(relay);
    }

    @Test
    void withoutABroadcastGrant_noStart() {
        when(guard.assertCanBroadcast(any())).thenReturn(Mono.error(ApiException.forbidden("no grant")));
        as("ROLE_OWNCAST").post().uri("/bff/owncast/user/broadcast").exchange().expectStatus().isForbidden();
        verifyNoInteractions(relay);
    }

    @Test
    void start_returnsTheIdToSendTo() {
        when(guard.assertCanBroadcast(any())).thenReturn(Mono.empty());
        when(relay.start(any(), eq("alice"))).thenReturn(
                new LiveBroadcastDto.Status(true, true, true, "id-1", java.time.Instant.EPOCH));
        as("ROLE_OWNCAST").post().uri("/bff/owncast/user/broadcast").exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.id").isEqualTo("id-1").jsonPath("$.mine").isEqualTo(true);
    }

    @Test
    void piece_isPassedOnWhole() {
        when(guard.assertCanBroadcast(any())).thenReturn(Mono.empty());
        piece(600_000).expectStatus().isNoContent();          // more than Spring's own 256 KB default
        verify(relay).piece(any(), eq("alice"), eq("id-1"), eq(3L), eq(new byte[600_000]));
        piece(LiveBroadcastController.MAX_PIECE_BYTES + 1).expectStatus().isEqualTo(413);
    }

    @Test
    void aBanDuringTheStream_cutsIt() {
        when(guard.assertCanBroadcast(any())).thenReturn(Mono.error(ApiException.forbidden("banned")));
        piece(10).expectStatus().isForbidden();
        verify(relay).stop(any(), eq("alice"), eq("id-1"));
        verify(relay, never()).piece(any(), any(), any(), anyLong(), any());
    }
}
