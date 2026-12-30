namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

internal partial class TlsServerCertificateImpl : TlsServerCertificate {
	protected global::Org.BouncyCastle.Tls.Certificate m_certificate;

	protected global::Org.BouncyCastle.Tls.CertificateStatus m_certificateStatus;

	protected global::Org.BouncyCastle.Tls.CertificateStatus[] m_certificateStatuses;

	/*
	 * @param certificateStatus   what {@link #getCertificateStatus()} answers with: up to TLS 1.2
	 *                            the "certificate_status" message as it arrived, which is the
	 *                            ocsp_multi list itself where the client asked with
	 *                            "status_request_v2"; from TLS 1.3 the first entry's staple.
	 * @param certificateStatuses one entry per certificate of <code>certificate</code>, null where
	 *                            that certificate was left unstapled.
	 */
	internal TlsServerCertificateImpl(global::Org.BouncyCastle.Tls.Certificate certificate, global::Org.BouncyCastle.Tls.CertificateStatus certificateStatus, global::Org.BouncyCastle.Tls.CertificateStatus[] certificateStatuses) {
		this.m_certificate = certificate;
		this.m_certificateStatus = certificateStatus;
		this.m_certificateStatuses = certificateStatuses;
	}

	public virtual global::Org.BouncyCastle.Tls.Certificate Certificate {
		get {
			return m_certificate;
		}
	}

	public virtual global::Org.BouncyCastle.Tls.CertificateStatus CertificateStatus {
		get {
			return m_certificateStatus;
		}
	}

	public virtual global::Org.BouncyCastle.Tls.CertificateStatus GetCertificateStatusAt(int index) {
		if (index < 0 || index >= m_certificateStatuses.Length) {
			return null;
		}
		return m_certificateStatuses[index];
	}
}
