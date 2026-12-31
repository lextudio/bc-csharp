namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

/// <summary>Base class for a TLS client or server.</summary>
public abstract partial class AbstractTlsPeer : ITlsPeer {
	private readonly ITlsCrypto crypto;

	private volatile ITlsCloseable closeHandle;

	protected AbstractTlsPeer(ITlsCrypto crypto) {
		this.crypto = crypto;
	}

	/// <summary>Get the <see cref="ProtocolVersion"/> values that are supported by this peer.</summary>
	/// <returns>an array of supported <see cref="ProtocolVersion"/> values.</returns>
	/// <remarks>
	/// WARNING: Mixing DTLS and TLS versions in the returned array is currently NOT supported. Use a
	/// separate (sub-)class for each case.
	/// </remarks>
	protected virtual ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv13.DownTo(ProtocolVersion.TLSv12);
	}

	protected abstract int[] SupportedCipherSuites { get; }

	public virtual void Cancel() {
		ITlsCloseable closeHandle = this.closeHandle;
		if (null != closeHandle) {
			closeHandle.Close();
		}
	}

	public virtual ITlsCrypto Crypto {
		get {
			return crypto;
		}
	}

	public virtual void NotifyCloseHandle(ITlsCloseable closeHandle) {
		this.closeHandle = closeHandle;
	}

	public virtual void NotifyHandshakeBeginning() {
	}

	public virtual int GetHandshakeTimeoutMillis() {
		return 0;
	}

	public virtual int GetHandshakeResendTimeMillis() {
		return 1000;
	}

	public virtual bool AllowRecordPacking() {
		return true;
	}

	public virtual bool AllowLegacyResumption() {
		return false;
	}

	public virtual int MaxCertificateChainLength {
		get {
			return 10;
		}
	}

	public virtual int MaxHandshakeMessageSize {
		get {
			return 32768;
		}
	}

	public virtual short[] PskKeyExchangeModes {
		get {
			return new short[] { PskKeyExchangeMode.psk_dhe_ke };
		}
	}

	public virtual bool RequiresCloseNotify() {
		return true;
	}

	public virtual bool RequiresExtendedMasterSecret() {
		return false;
	}

	public virtual bool ShouldCheckSigAlgOfPeerCerts() {
		return true;
	}

	public virtual bool ShouldUseExtendedMasterSecret() {
		return true;
	}

	public virtual bool ShouldUseExtendedPadding() {
		return false;
	}

	public virtual bool ShouldUseGmtUnixTime() {
		/*
		 * draft-mathewson-no-gmtunixtime-00 2. For the reasons we discuss above, we recommend that
		 * TLS implementors MUST by default set the entire value the ClientHello.Random and
		 * ServerHello.Random fields, including gmt_unix_time, to a cryptographically random
		 * sequence.
		 */
		return false;
	}

	public virtual void NotifySecureRenegotiation(bool secureRenegotiation) {
		if (!secureRenegotiation) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
	}

	public virtual ITlsKeyExchangeFactory KeyExchangeFactory {
		get {
			return new DefaultTlsKeyExchangeFactory();
		}
	}

	public virtual void NotifyAlertRaised(short alertLevel, short alertDescription, string message, System.Exception cause) {
	}

	public virtual void NotifyAlertReceived(short alertLevel, short alertDescription) {
	}

	public virtual void NotifyConnectionClosed() {
	}

	public virtual void NotifyHandshakeComplete() {
	}

	public virtual ITlsHeartbeat Heartbeat {
		get {
			return null;
		}
	}

	public virtual short HeartbeatPolicy {
		get {
			return HeartbeatMode.peer_not_allowed_to_send;
		}
	}

	public virtual int RenegotiationPolicy {
		get {
			return global::Org.BouncyCastle.Tls.RenegotiationPolicy.Deny;
		}
	}

	public abstract int[] CipherSuites { get; }

	public abstract ProtocolVersion[] ProtocolVersions { get; }
}
