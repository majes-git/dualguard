package io.github.majesgit.dualguard;

import android.net.DnsResolver;
import android.os.CancellationSignal;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import io.github.majesgit.dualguard.core.mobile.Resolver;

/**
 * Asks the DNS servers of the network below the VPN, because this app is outside of it. The
 * system also uses its "Private DNS" (DNS over TLS) for that.
 */
final class SystemResolver implements Resolver {
    @Override
    public byte[] query(byte[] query) throws Exception {
        CompletableFuture<byte[]> result = new CompletableFuture<>();
        CancellationSignal cancel = new CancellationSignal();
        DnsResolver.getInstance().rawQuery(null, query, DnsResolver.FLAG_EMPTY, Runnable::run, cancel,
                new DnsResolver.Callback<byte[]>() {
                    @Override
                    public void onAnswer(byte[] answer, int rcode) {
                        result.complete(answer);
                    }

                    @Override
                    public void onError(DnsResolver.DnsException error) {
                        result.completeExceptionally(error);
                    }
                });
        try {
            return result.get(6, TimeUnit.SECONDS);
        } finally {
            cancel.cancel();
        }
    }
}
