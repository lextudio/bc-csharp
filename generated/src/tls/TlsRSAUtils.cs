namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using TlsEncryptor = Org.BouncyCastle.Tls.Crypto.TlsEncryptor;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * RSA utility methods.
 */
public abstract partial class TlsRsaUtils {
	/*
	 * Generate a pre_master_secret and send it encrypted to the server.
	 *
	 * @deprecated Use
	 *             {@link TlsUtils#generateEncryptedPreMasterSecret(TlsContext, TlsEncryptor, OutputStream)}
	 *             instead.
	 */
	public static TlsSecret GenerateEncryptedPreMasterSecret(TlsContext context, TlsCertificate certificate, OutputStream output) {
		TlsEncryptor encryptor = certificate.CreateEncryptor(TlsCertificateRole.RsaEncryption);
		return TlsUtilities.GenerateEncryptedPreMasterSecret(context, encryptor, output);
	}
}
