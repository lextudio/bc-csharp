namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * Carrier class for general security parameters.
 */
public partial class SecurityParameters {
	internal int entity = -1;

	internal bool resumedSession = false;

	internal bool renegotiating = false;

	internal bool secureRenegotiation = false;

	internal int cipherSuite = global::Org.BouncyCastle.Tls.CipherSuite.TLS_NULL_WITH_NULL_NULL;

	internal short maxFragmentLength = unchecked((short)(-1));

	internal int prfAlgorithm = -1;

	internal int prfCryptoHashAlgorithm = -1;

	internal int prfHashLength = -1;

	internal int verifyDataLength = -1;

	internal TlsSecret baseKeyClient = null;

	internal TlsSecret baseKeyServer = null;

	internal TlsSecret earlyExporterMasterSecret = null;

	internal TlsSecret earlySecret = null;

	internal TlsSecret exporterMasterSecret = null;

	internal TlsSecret handshakeSecret = null;

	internal TlsSecret masterSecret = null;

	internal TlsSecret trafficSecretClient = null;

	internal TlsSecret trafficSecretServer = null;

	internal byte[] clientRandom = null;

	internal byte[] serverRandom = null;

	internal byte[] sessionHash = null;

	internal byte[] sessionID = null;

	internal byte[] pskIdentity = null;

	internal byte[] srpIdentity = null;

	internal byte[] tlsServerEndPoint = null;

	internal byte[] tlsUnique = null;

	internal bool encryptThenMAC = false;

	internal bool extendedMasterSecret = false;

	internal bool extendedPadding = false;

	internal bool truncatedHMac = false;

	internal ProtocolName applicationProtocol = null;

	internal bool applicationProtocolSet = false;

	internal short[] clientCertTypes = null;

	internal Vector<object> clientServerNames = null;

	internal Vector<object> clientSigAlgs = null;

	internal Vector<object> clientSigAlgsCert = null;

	internal int[] clientSupportedGroups = null;

	internal Vector<object> serverSigAlgs = null;

	internal Vector<object> serverSigAlgsCert = null;

	internal int[] serverSupportedGroups = null;

	internal int keyExchangeAlgorithm = -1;

	internal Certificate localCertificate = null;

	internal Certificate peerCertificate = null;

	internal ProtocolVersion m_negotiatedVersion = null;

	internal int negotiatedGroup = -1;

	internal int statusRequestVersion = 0;

	internal short clientCertificateType = CertificateType.X509;

	internal short serverCertificateType = CertificateType.X509;

	// TODO[tls-ops] Investigate whether we can handle verify data using TlsSecret
	internal byte[] localVerifyData = null;

	internal byte[] peerVerifyData = null;

	/* Connection ID we use during communication to the peer. */
	internal byte[] connectionIDLocal;

	/* Connection ID our peer uses for communication to us. */
	internal byte[] connectionIDPeer;

	internal virtual void Clear() {
		this.sessionHash = null;
		this.sessionID = null;
		this.clientCertTypes = null;
		this.clientServerNames = null;
		this.clientSigAlgs = null;
		this.clientSigAlgsCert = null;
		this.clientSupportedGroups = null;
		this.serverSigAlgs = null;
		this.serverSigAlgsCert = null;
		this.serverSupportedGroups = null;
		this.statusRequestVersion = 0;
		this.baseKeyClient = ClearSecret(baseKeyClient);
		this.baseKeyServer = ClearSecret(baseKeyServer);
		this.earlyExporterMasterSecret = ClearSecret(earlyExporterMasterSecret);
		this.earlySecret = ClearSecret(earlySecret);
		this.exporterMasterSecret = ClearSecret(exporterMasterSecret);
		this.handshakeSecret = ClearSecret(handshakeSecret);
		this.masterSecret = ClearSecret(masterSecret);
	}

	/*
	 * @return {@link ConnectionEnd}
	 */
	public virtual int Entity {
		get {
			return entity;
		}
	}

	public virtual bool IsResumedSession {
		get {
			return resumedSession;
		}
	}

	public virtual bool IsRenegotiating() {
		return renegotiating;
	}

	public virtual bool IsSecureRenegotiation {
		get {
			return secureRenegotiation;
		}
	}

	/*
	 * @return {@link CipherSuite}
	 */
	public virtual int CipherSuite {
		get {
			return cipherSuite;
		}
	}

	public virtual short[] ClientCertTypes {
		get {
			return clientCertTypes;
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> ClientServerNames {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(clientServerNames);
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ClientSigAlgs {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(clientSigAlgs);
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ClientSigAlgsCert {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(clientSigAlgsCert);
		}
	}

	public virtual int[] ClientSupportedGroups {
		get {
			return clientSupportedGroups;
		}
	}

	public virtual byte[] ConnectionIDLocal {
		get {
			return connectionIDLocal;
		}
	}

	public virtual byte[] ConnectionIDPeer {
		get {
			return connectionIDPeer;
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ServerSigAlgs {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(serverSigAlgs);
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ServerSigAlgsCert {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(serverSigAlgsCert);
		}
	}

	public virtual int[] ServerSupportedGroups {
		get {
			return serverSupportedGroups;
		}
	}

	/*
	 * @return {@link CompressionMethod}
	 *
	 * @deprecated Will be removed. Use constant CompressionMethod._null instead.
	 */
	public virtual short GetCompressionAlgorithm() {
		return CompressionMethod._null;
	}

	/*
	 * @return {@link MaxFragmentLength}, or -1 if none
	 */
	public virtual short MaxFragmentLength {
		get {
			return maxFragmentLength;
		}
	}

	/*
	 * @deprecated Use {@link #getPRFAlgorithm()} instead.
	 */
	public virtual int GetPrfAlgorithm() {
		return prfAlgorithm;
	}

	/*
	 * @return {@link PRFAlgorithm}
	 */
	public virtual int GetPRFAlgorithm() {
		return prfAlgorithm;
	}

	/*
	 * @return {@link CryptoHashAlgorithm} for the current {@link PRFAlgorithm}
	 */
	public virtual int PrfCryptoHashAlgorithm {
		get {
			return prfCryptoHashAlgorithm;
		}
	}

	public virtual int PrfHashLength {
		get {
			return prfHashLength;
		}
	}

	public virtual int VerifyDataLength {
		get {
			return verifyDataLength;
		}
	}

	public virtual TlsSecret BaseKeyClient {
		get {
			return baseKeyClient;
		}
	}

	public virtual TlsSecret BaseKeyServer {
		get {
			return baseKeyServer;
		}
	}

	public virtual TlsSecret EarlyExporterMasterSecret {
		get {
			return earlyExporterMasterSecret;
		}
	}

	public virtual TlsSecret EarlySecret {
		get {
			return earlySecret;
		}
	}

	public virtual TlsSecret ExporterMasterSecret {
		get {
			return exporterMasterSecret;
		}
	}

	public virtual TlsSecret HandshakeSecret {
		get {
			return handshakeSecret;
		}
	}

	public virtual TlsSecret MasterSecret {
		get {
			return masterSecret;
		}
	}

	public virtual TlsSecret TrafficSecretClient {
		get {
			return trafficSecretClient;
		}
	}

	public virtual TlsSecret TrafficSecretServer {
		get {
			return trafficSecretServer;
		}
	}

	public virtual byte[] ClientRandom {
		get {
			return clientRandom;
		}
	}

	public virtual byte[] ServerRandom {
		get {
			return serverRandom;
		}
	}

	public virtual byte[] SessionHash {
		get {
			return sessionHash;
		}
	}

	public virtual byte[] SessionID {
		get {
			return sessionID;
		}
	}

	public virtual byte[] PskIdentity {
		get {
			return pskIdentity;
		}
	}

	public virtual byte[] SrpIdentity {
		get {
			return srpIdentity;
		}
	}

	public virtual byte[] TlsServerEndPoint {
		get {
			return tlsServerEndPoint;
		}
	}

	public virtual byte[] TlsUnique {
		get {
			return tlsUnique;
		}
	}

	public virtual bool IsEncryptThenMac {
		get {
			return encryptThenMAC;
		}
	}

	public virtual bool IsExtendedMasterSecret {
		get {
			return extendedMasterSecret;
		}
	}

	public virtual bool IsExtendedPadding {
		get {
			return extendedPadding;
		}
	}

	public virtual bool IsTruncatedHmac {
		get {
			return truncatedHMac;
		}
	}

	public virtual ProtocolName ApplicationProtocol {
		get {
			return applicationProtocol;
		}
	}

	public virtual bool IsApplicationProtocolSet {
		get {
			return applicationProtocolSet;
		}
	}

	public virtual byte[] LocalVerifyData {
		get {
			return localVerifyData;
		}
	}

	public virtual byte[] PeerVerifyData {
		get {
			return peerVerifyData;
		}
	}

	public virtual int KeyExchangeAlgorithm {
		get {
			return keyExchangeAlgorithm;
		}
	}

	public virtual Certificate LocalCertificate {
		get {
			return localCertificate;
		}
	}

	public virtual Certificate PeerCertificate {
		get {
			return peerCertificate;
		}
	}

	public virtual ProtocolVersion NegotiatedVersion {
		get {
			return m_negotiatedVersion;
		}
	}

	/*
	 * The named group selected by the server for key exchange (if any), or -1 when not negotiated.
	 * <br/>
	 * See {@link NamedGroup} for group constants. Currently not set (i.e. -1) when pre-1.3 version negotiated. Not all
	 * TLS 1.3 key exchanges negotiate a group (e.g. PskKeyExchangeMode.psk_ke).
	 */
	public virtual int NegotiatedGroup {
		get {
			return negotiatedGroup;
		}
	}

	public virtual int StatusRequestVersion {
		get {
			return statusRequestVersion;
		}
	}

	public virtual short ClientCertificateType {
		get {
			return clientCertificateType;
		}
	}

	public virtual short ServerCertificateType {
		get {
			return serverCertificateType;
		}
	}

	private static TlsSecret ClearSecret(TlsSecret secret) {
		if (null != secret) {
			secret.Destroy();
		}
		return null;
	}
}
