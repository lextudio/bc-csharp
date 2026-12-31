namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class TlsSessionImpl : ITlsSession {
	internal readonly byte[] m_sessionID;

	internal readonly SessionParameters m_sessionParameters;

	internal bool m_resumable;

	internal TlsSessionImpl(byte[] sessionID, SessionParameters sessionParameters) {
		if (sessionID == null) {
			throw new System.ArgumentException("'sessionID' cannot be null");
		}
		if (sessionID.Length > 32) {
			throw new System.ArgumentException("'sessionID' cannot be longer than 32 bytes");
		}
		this.m_sessionID = Arrays.Clone(sessionID);
		this.m_sessionParameters = sessionParameters;
		this.m_resumable = sessionID.Length > 0 && null != sessionParameters;
	}

	public virtual SessionParameters ExportSessionParameters() {
		lock (this) {
			return this.m_sessionParameters == null ? null : this.m_sessionParameters.Copy();
		}
	}

	public virtual byte[] SessionID {
		get {
			lock (this) {
				return m_sessionID;
			}
		}
	}

	public virtual void Invalidate() {
		lock (this) {
			this.m_resumable = false;
		}
	}

	public virtual bool IsResumable {
		get {
			lock (this) {
				return m_resumable;
			}
		}
	}
}
