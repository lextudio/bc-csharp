namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class TlsFatalAlert : TlsException {
	private static string GetMessage(short alertDescription, string detailMessage) {
		string msg = global::Org.BouncyCastle.Tls.AlertDescription.GetText(alertDescription);
		if (null != detailMessage) {
			msg += "; " + detailMessage;
		}
		return msg;
	}

	protected short m_alertDescription;

	public TlsFatalAlert(short alertDescription) : this(alertDescription, (string)(null)) {
	}

	public TlsFatalAlert(short alertDescription, string detailMessage) : this(alertDescription, detailMessage, null) {
	}

	public TlsFatalAlert(short alertDescription, System.Exception alertCause) : this(alertDescription, null, alertCause) {
	}

	public TlsFatalAlert(short alertDescription, string detailMessage, System.Exception alertCause) : base(GetMessage(alertDescription, detailMessage), alertCause) {
		this.m_alertDescription = alertDescription;
	}

	public virtual short AlertDescription {
		get {
			return m_alertDescription;
		}
	}
}
