namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

public sealed partial class SessionParameters {
	public sealed partial class Builder {
		internal int cipherSuite = -1;

		internal Certificate localCertificate = null;

		internal ITlsSecret masterSecret = null;

		internal ProtocolVersion negotiatedVersion;

		internal Certificate peerCertificate = null;

		internal byte[] pskIdentity = null;

		internal byte[] srpIdentity = null;

		internal byte[] encodedServerExtensions = null;

		internal bool extendedMasterSecret = false;

		public Builder() {
		}

		public SessionParameters Build() {
			Validate(this.cipherSuite >= 0, "cipherSuite");
			Validate(this.masterSecret != null, "masterSecret");
			return new SessionParameters(cipherSuite, localCertificate, masterSecret, negotiatedVersion, peerCertificate, pskIdentity, srpIdentity, encodedServerExtensions, extendedMasterSecret);
		}

		public SessionParameters.Builder SetCipherSuite(int cipherSuite) {
			this.cipherSuite = cipherSuite;
			return this;
		}

		public SessionParameters.Builder SetExtendedMasterSecret(bool extendedMasterSecret) {
			this.extendedMasterSecret = extendedMasterSecret;
			return this;
		}

		public SessionParameters.Builder SetLocalCertificate(Certificate localCertificate) {
			this.localCertificate = localCertificate;
			return this;
		}

		public SessionParameters.Builder SetMasterSecret(ITlsSecret masterSecret) {
			this.masterSecret = masterSecret;
			return this;
		}

		public SessionParameters.Builder SetNegotiatedVersion(ProtocolVersion negotiatedVersion) {
			this.negotiatedVersion = negotiatedVersion;
			return this;
		}

		public SessionParameters.Builder SetPeerCertificate(Certificate peerCertificate) {
			this.peerCertificate = peerCertificate;
			return this;
		}

		public SessionParameters.Builder SetPskIdentity(byte[] pskIdentity) {
			this.pskIdentity = pskIdentity;
			return this;
		}

		public SessionParameters.Builder SetSrpIdentity(byte[] srpIdentity) {
			this.srpIdentity = srpIdentity;
			return this;
		}

		public SessionParameters.Builder SetServerExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> serverExtensions) {
			Hashtable<object, object> serverExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverExtensions, (Hashtable<object, object>)null);
			if (serverExtensions_ == null || serverExtensions_.IsEmpty()) {
				encodedServerExtensions = null;
			}
			else {
				ByteArrayOutputStream buf = new ByteArrayOutputStream();
				TlsProtocol.WriteExtensions(buf, serverExtensions_);
				encodedServerExtensions = buf.ToByteArray();
			}
			return this;
		}

		internal void Validate(bool condition, string parameter) {
			if (!condition) {
				throw new System.InvalidOperationException("Required session parameter '" + parameter + "' not configured");
			}
		}
	}

	private int cipherSuite;

	private Certificate localCertificate;

	private ITlsSecret masterSecret;

	private ProtocolVersion negotiatedVersion;

	private Certificate peerCertificate;

	private byte[] pskIdentity = null;

	private byte[] srpIdentity = null;

	private byte[] encodedServerExtensions;

	private bool extendedMasterSecret;

	private SessionParameters(int cipherSuite, Certificate localCertificate, ITlsSecret masterSecret, ProtocolVersion negotiatedVersion, Certificate peerCertificate, byte[] pskIdentity, byte[] srpIdentity, byte[] encodedServerExtensions, bool extendedMasterSecret) {
		this.cipherSuite = cipherSuite;
		this.localCertificate = localCertificate;
		this.masterSecret = masterSecret;
		this.negotiatedVersion = negotiatedVersion;
		this.peerCertificate = peerCertificate;
		this.pskIdentity = Arrays.Clone(pskIdentity);
		this.srpIdentity = Arrays.Clone(srpIdentity);
		this.encodedServerExtensions = encodedServerExtensions;
		this.extendedMasterSecret = extendedMasterSecret;
	}

	public void Clear() {
		if (this.masterSecret != null) {
			this.masterSecret.Destroy();
		}
	}

	public SessionParameters Copy() {
		return new SessionParameters(cipherSuite, localCertificate, masterSecret, negotiatedVersion, peerCertificate, pskIdentity, srpIdentity, encodedServerExtensions, extendedMasterSecret);
	}

	public int CipherSuite {
		get {
			return cipherSuite;
		}
	}

	public Certificate LocalCertificate {
		get {
			return localCertificate;
		}
	}

	public ITlsSecret MasterSecret {
		get {
			return masterSecret;
		}
	}

	public ProtocolVersion NegotiatedVersion {
		get {
			return negotiatedVersion;
		}
	}

	public Certificate PeerCertificate {
		get {
			return peerCertificate;
		}
	}

	public byte[] PskIdentity {
		get {
			return pskIdentity;
		}
	}

	public byte[] SrpIdentity {
		get {
			return srpIdentity;
		}
	}

	public bool IsExtendedMasterSecret {
		get {
			return extendedMasterSecret;
		}
	}

	public System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> ReadServerExtensions() {
		if (encodedServerExtensions == null) {
			return null;
		}
		ByteArrayInputStream buf = new ByteArrayInputStream(encodedServerExtensions);
		return Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(TlsProtocol.ReadExtensions(buf));
	}
}
