namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class TlsFatalAlertReceived : TlsException {
	protected short m_alertDescription;

	public TlsFatalAlertReceived(short alertDescription) : base(global::Org.BouncyCastle.Tls.AlertDescription.GetText(alertDescription)) {
		this.m_alertDescription = alertDescription;
	}

	public virtual short AlertDescription {
		get {
			return m_alertDescription;
		}
	}
}
