namespace Org.BouncyCastle.Tls;

using Sharpen;

public abstract partial class ServerOnlyTlsAuthentication : TlsAuthentication {
	public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) {
		return null;
	}

	public abstract void NotifyServerCertificate(TlsServerCertificate a0);
}
