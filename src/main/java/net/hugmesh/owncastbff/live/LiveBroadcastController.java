package net.hugmesh.owncastbff.live;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.owncastbff.access.OwncastBroadcastGuard;
import net.hugmesh.owncastbff.security.PrincipalDomain;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Going live from the browser: start, send the recording piece by piece, stop.
 *
 * <p>Security: the {@code ROLE_OWNCAST} floor of {@code /bff/owncast/user/**}, and
 * {@link OwncastBroadcastGuard} on the start AND on every piece, so a ban or a grant taken
 * back cuts a running stream within a second. The owner and brand come from the JWT.
 */
@Tag(name = "Owncast Live", description = "Going live from the browser (camera or avatar). ROLE_OWNCAST "
        + "floor; an active broadcast grant is checked on the start and on every piece.")
@RestController
@RequestMapping("/bff/owncast/user/broadcast")
public class LiveBroadcastController {

    /** About a second of 720p is 0.4 MB; this leaves room for a slow moment. */
    static final int MAX_PIECE_BYTES = 4 * 1024 * 1024;

    private final LiveBroadcastRelay relay;
    private final OwncastBroadcastGuard guard;
    private final PrincipalDomain principalDomain;

    public LiveBroadcastController(LiveBroadcastRelay relay, OwncastBroadcastGuard guard,
                                   PrincipalDomain principalDomain) {
        this.relay = relay;
        this.guard = guard;
        this.principalDomain = principalDomain;
    }

    @Operation(operationId = "getLiveStatus", summary = "Whether going live from the browser works on this "
            + "mesh, and whether somebody (or the caller) is on air.")
    @GetMapping
    public Mono<LiveBroadcastDto.Status> status(Authentication auth) {
        return owner(auth).map(o -> relay.status(o.domain(), o.subject()));
    }

    @Operation(operationId = "startLive", summary = "Go live. Replaces the caller's own earlier broadcast.")
    @ApiResponses({
        @ApiResponse(responseCode = "200", description = "On air; send pieces to the returned id"),
        @ApiResponse(responseCode = "403", description = "No active broadcast grant, or banned", content = @Content),
        @ApiResponse(responseCode = "409", description = "Somebody else is live", content = @Content),
        @ApiResponse(responseCode = "503", description = "This mesh has no converter", content = @Content)
    })
    @PostMapping
    public Mono<LiveBroadcastDto.Status> start(Authentication auth) {
        return guard.assertCanBroadcast(auth)
                .then(Mono.defer(() -> owner(auth)))
                .map(o -> relay.start(o.domain(), o.subject()));
    }

    @Operation(operationId = "sendLivePiece", summary = "The next piece of the recording (WebM or MP4 bytes), "
            + "numbered from 0 and sent in order.",
            requestBody = @io.swagger.v3.oas.annotations.parameters.RequestBody(required = true,
                    content = @Content(mediaType = MediaType.APPLICATION_OCTET_STREAM_VALUE,
                            schema = @Schema(type = "string", format = "binary"))))
    @ApiResponses({
        @ApiResponse(responseCode = "204", description = "Passed on"),
        @ApiResponse(responseCode = "403", description = "The broadcast grant ended, or a ban; the stream is cut", content = @Content),
        @ApiResponse(responseCode = "409", description = "A piece is missing", content = @Content),
        @ApiResponse(responseCode = "410", description = "This broadcast has ended", content = @Content),
        @ApiResponse(responseCode = "413", description = "The piece is too large", content = @Content)
    })
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PostMapping(path = "/{id}/pieces/{number}", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public Mono<Void> piece(@PathVariable("id") String id, @PathVariable("number") long number,
                            Authentication auth, @Parameter(hidden = true) ServerHttpRequest request) {
        return owner(auth).flatMap(o -> guard.assertCanBroadcast(auth)
                .doOnError(e -> relay.stop(o.domain(), o.subject(), id))
                .then(bytesOf(request))
                .doOnNext(bytes -> relay.piece(o.domain(), o.subject(), id, number, bytes))
                .then());
    }

    private static Mono<byte[]> bytesOf(ServerHttpRequest request) {
        return DataBufferUtils.join(request.getBody(), MAX_PIECE_BYTES)
                .onErrorMap(DataBufferLimitException.class, e -> new ApiException(
                        HttpStatus.CONTENT_TOO_LARGE, "That part of the stream is too large."))
                .map(buffer -> {
                    byte[] bytes = new byte[buffer.readableByteCount()];
                    buffer.read(bytes);
                    DataBufferUtils.release(buffer);
                    return bytes;
                });
    }

    @Operation(operationId = "stopLive", summary = "Stop the caller's broadcast. Always allowed; nothing to stop is fine.")
    @ApiResponses(@ApiResponse(responseCode = "204", description = "Off air"))
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    public Mono<Void> stop(@PathVariable("id") String id, Authentication auth) {
        return owner(auth).doOnNext(o -> relay.stop(o.domain(), o.subject(), id)).then();
    }

    private record Owner(String domain, String subject) {}

    private Mono<Owner> owner(Authentication auth) {
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt && jwt.getSubject() != null
                && !jwt.getSubject().isBlank()) {
            String domain = principalDomain.forScope(jwt);
            return Mono.just(new Owner(domain == null ? DomainRegistry.DEFAULT_DOMAIN : domain, jwt.getSubject()));
        }
        return Mono.error(ApiException.unauthorized("an authenticated streamer subject is required"));
    }
}
