namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public abstract partial class ServerOnlyTlsAuthentication : ITlsAuthentication {
	public ITlsCredentials GetClientCredentials(CertificateRequest certificateRequest) {
		return null;
	}

	public abstract void NotifyServerCertificate(ITlsServerCertificate a0);
}
