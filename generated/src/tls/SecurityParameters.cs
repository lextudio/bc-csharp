namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>Carrier class for general security parameters.</summary>
public partial class SecurityParameters {
	internal int entity = -1;

	internal bool resumedSession = false;

	internal bool renegotiating = false;

	internal bool secureRenegotiation = false;

	internal int cipherSuite = global::Org.BouncyCastle.Tls.CipherSuite.TlsNullWithNullNull;

	internal short maxFragmentLength = unchecked((short)(-1));

	internal int prfAlgorithm = -1;

	internal int prfCryptoHashAlgorithm = -1;

	internal int prfHashLength = -1;

	internal int verifyDataLength = -1;

	internal ITlsSecret baseKeyClient = null;

	internal ITlsSecret baseKeyServer = null;

	internal ITlsSecret earlyExporterMasterSecret = null;

	internal ITlsSecret earlySecret = null;

	internal ITlsSecret exporterMasterSecret = null;

	internal ITlsSecret handshakeSecret = null;

	internal ITlsSecret masterSecret = null;

	internal ITlsSecret trafficSecretClient = null;

	internal ITlsSecret trafficSecretServer = null;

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

	/// <summary>Connection ID we use during communication to the peer.</summary>
	internal byte[] connectionIDLocal;

	/// <summary>Connection ID our peer uses for communication to us.</summary>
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

	/// <returns><see cref="ConnectionEnd"/></returns>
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

	public virtual bool IsRenegotiating {
		get {
			return renegotiating;
		}
	}

	public virtual bool IsSecureRenegotiation {
		get {
			return secureRenegotiation;
		}
	}

	/// <returns><see cref="global::Org.BouncyCastle.Tls.CipherSuite"/></returns>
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

	/// <value><see cref="CompressionMethod"/></value>
	/// <remarks>Deprecated. Will be removed. Use constant CompressionMethod._null instead.</remarks>
	public virtual short CompressionAlgorithm {
		get {
			return CompressionMethod._null;
		}
	}

	/// <returns><see cref="global::Org.BouncyCastle.Tls.MaxFragmentLength"/>, or -1 if none</returns>
	public virtual short MaxFragmentLength {
		get {
			return maxFragmentLength;
		}
	}

	/// <remarks>Deprecated. Use <see cref="SecurityParameters.PRFAlgorithm"/> instead.</remarks>
	public virtual int GetPrfAlgorithm() {
		return prfAlgorithm;
	}

	/// <value><see cref="PrfAlgorithm"/></value>
	public virtual int PRFAlgorithm {
		get {
			return prfAlgorithm;
		}
	}

	/// <returns><see cref="CryptoHashAlgorithm"/> for the current <see cref="PrfAlgorithm"/></returns>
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

	public virtual ITlsSecret BaseKeyClient {
		get {
			return baseKeyClient;
		}
	}

	public virtual ITlsSecret BaseKeyServer {
		get {
			return baseKeyServer;
		}
	}

	public virtual ITlsSecret EarlyExporterMasterSecret {
		get {
			return earlyExporterMasterSecret;
		}
	}

	public virtual ITlsSecret EarlySecret {
		get {
			return earlySecret;
		}
	}

	public virtual ITlsSecret ExporterMasterSecret {
		get {
			return exporterMasterSecret;
		}
	}

	public virtual ITlsSecret HandshakeSecret {
		get {
			return handshakeSecret;
		}
	}

	public virtual ITlsSecret MasterSecret {
		get {
			return masterSecret;
		}
	}

	public virtual ITlsSecret TrafficSecretClient {
		get {
			return trafficSecretClient;
		}
	}

	public virtual ITlsSecret TrafficSecretServer {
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

	/// <summary>
	/// The named group selected by the server for key exchange (if any), or -1 when not negotiated.
	///
	/// See <see cref="NamedGroup"/> for group constants. Currently not set (i.e. -1) when pre-1.3 version negotiated. Not all
	/// TLS 1.3 key exchanges negotiate a group (e.g. PskKeyExchangeMode.psk_ke).
	/// </summary>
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

	private static ITlsSecret ClearSecret(ITlsSecret secret) {
		if (null != secret) {
			secret.Destroy();
		}
		return null;
	}
}
