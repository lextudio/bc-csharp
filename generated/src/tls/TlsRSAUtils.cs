namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using ITlsEncryptor = Org.BouncyCastle.Tls.Crypto.ITlsEncryptor;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>RSA utility methods.</summary>
public abstract partial class TlsRsaUtils {
	/// <summary>Generate a pre_master_secret and send it encrypted to the server.</summary>
	/// <remarks>
	/// Deprecated. Use
	///             <see cref="TlsUtilities.GenerateEncryptedPreMasterSecret"/>
	///             instead.
	/// </remarks>
	public static ITlsSecret GenerateEncryptedPreMasterSecret(ITlsContext context, ITlsCertificate certificate, OutputStream output) {
		ITlsEncryptor encryptor = certificate.CreateEncryptor(TlsCertificateRole.RsaEncryption);
		return TlsUtilities.GenerateEncryptedPreMasterSecret(context, encryptor, output);
	}
}
