namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

/*
 * Base class for a TLS client or server.
 */
public abstract partial class AbstractTlsPeer : TlsPeer {
	private readonly TlsCrypto crypto;

	private volatile TlsCloseable closeHandle;

	protected AbstractTlsPeer(TlsCrypto crypto) {
		this.crypto = crypto;
	}

	/*
	 * Get the {@link ProtocolVersion} values that are supported by this peer.
	 * <p/>
	 * WARNING: Mixing DTLS and TLS versions in the returned array is currently NOT supported. Use a
	 * separate (sub-)class for each case.
	 *
	 * @return an array of supported {@link ProtocolVersion} values.
	 */
	protected virtual ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv13.DownTo(ProtocolVersion.TLSv12);
	}

	protected abstract int[] GetSupportedCipherSuites();

	public virtual void Cancel() {
		TlsCloseable closeHandle = this.closeHandle;
		if (null != closeHandle) {
			closeHandle.Close();
		}
	}

	public virtual TlsCrypto Crypto {
		get {
			return crypto;
		}
	}

	public virtual void NotifyCloseHandle(TlsCloseable closeHandle) {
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

	public virtual int GetMaxCertificateChainLength() {
		return 10;
	}

	public virtual int GetMaxHandshakeMessageSize() {
		return 32768;
	}

	public virtual short[] GetPskKeyExchangeModes() {
		return new short[] { PskKeyExchangeMode.psk_dhe_ke };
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

	public virtual TlsKeyExchangeFactory GetKeyExchangeFactory() {
		return new DefaultTlsKeyExchangeFactory();
	}

	public virtual void NotifyAlertRaised(short alertLevel, short alertDescription, string message, System.Exception cause) {
	}

	public virtual void NotifyAlertReceived(short alertLevel, short alertDescription) {
	}

	public virtual void NotifyConnectionClosed() {
	}

	public virtual void NotifyHandshakeComplete() {
	}

	public virtual TlsHeartbeat GetHeartbeat() {
		return null;
	}

	public virtual short GetHeartbeatPolicy() {
		return HeartbeatMode.peer_not_allowed_to_send;
	}

	public virtual int GetRenegotiationPolicy() {
		return RenegotiationPolicy.DENY;
	}

	public abstract int[] GetCipherSuites();

	public abstract ProtocolVersion[] GetProtocolVersions();
}
