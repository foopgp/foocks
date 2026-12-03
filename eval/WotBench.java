// WotBench KEYRING ROOT_FPR - pgpainless-wot (foodjis-android's call): which uids authenticate fully,
// counting only paths that end on the certificate asked about. Prints: fpr \t uid
import java.io.FileInputStream;
import java.util.*;
import org.bouncycastle.openpgp.*;
import org.pgpainless.PGPainless;
import org.pgpainless.wot.*;
import org.pgpainless.wot.api.*;
import org.pgpainless.wot.network.*;

public class WotBench {
    public static void main(String[] a) throws Exception {
        long t0 = System.nanoTime();
        PGPPublicKeyRingCollection rings = PGPainless.readKeyRing().publicKeyRingCollection(new FileInputStream(a[0]));
        Network net = new PGPNetworkParser(new KeyRingCertificateStore(rings)).buildNetwork(PGPainless.getPolicy(), ReferenceTime.now());
        WebOfTrustAPI api = new WebOfTrustAPI(net, new Roots(List.of(new Root(new Fingerprint(a[1]), 120))), false, false, AuthenticationLevel.Fully, ReferenceTime.now());
        int n = 0;
        for (PGPPublicKeyRing r : rings) {
            String fp = org.bouncycastle.util.encoders.Hex.toHexString(r.getPublicKey().getFingerprint()).toUpperCase();
            Iterator<String> it;
            try { it = r.getPublicKey().getUserIDs(); } catch (Exception e) { System.err.println("skip " + fp); continue; }
            while (it.hasNext()) {
                String uid = it.next();
                try {
                    AuthenticateAPI.Result res = api.authenticate(new Fingerprint(fp), uid, false);
                    int amount = 0;
                    for (var e : res.getBinding().getPaths().getItems())
                        if (e.getKey().getTarget().getFingerprint().toString().equalsIgnoreCase(fp)) amount += e.getValue();
                    if (amount >= res.getTargetAmount()) { System.out.println(fp + "\t" + uid.replace('\t', ' ')); n++; }
                } catch (Exception e) { System.err.println("err " + fp + " " + e); }
            }
        }
        System.err.printf("authenticated bindings: %d, time %.3f s%n", n, (System.nanoTime() - t0) / 1e9);
    }
}
