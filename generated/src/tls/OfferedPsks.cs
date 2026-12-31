namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using ITlsHash = Org.BouncyCastle.Tls.Crypto.ITlsHash;
using TlsHashOutputStream = Org.BouncyCastle.Tls.Crypto.TlsHashOutputStream;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

public partial class OfferedPsks {
	internal partial class BindersConfig {
		internal readonly ITlsPsk[] m_psks;

		internal readonly short[] m_pskKeyExchangeModes;

		internal readonly ITlsSecret[] m_earlySecrets;

		internal readonly int m_bindersSize;

		internal BindersConfig(ITlsPsk[] psks, short[] pskKeyExchangeModes, ITlsSecret[] earlySecrets, int bindersSize) {
			this.m_psks = psks;
			this.m_pskKeyExchangeModes = pskKeyExchangeModes;
			this.m_earlySecrets = earlySecrets;
			this.m_bindersSize = bindersSize;
		}
	}

	internal partial class SelectedConfig {
		internal readonly int m_index;

		internal readonly ITlsPsk m_psk;

		internal readonly short[] m_pskKeyExchangeModes;

		internal readonly ITlsSecret m_earlySecret;

		internal SelectedConfig(int index, ITlsPsk psk, short[] pskKeyExchangeModes, ITlsSecret earlySecret) {
			this.m_index = index;
			this.m_psk = psk;
			this.m_pskKeyExchangeModes = pskKeyExchangeModes;
			this.m_earlySecret = earlySecret;
		}
	}

	protected readonly Vector<object> identities;

	protected readonly Vector<object> binders;

	protected readonly int bindersSize;

	public OfferedPsks(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.PskIdentity> identities) : this(Org.BouncyCastle.Sharpen.NetCollections.From(identities, (Vector<object>)null), null, -1) {
		Vector<object> identities_ = Org.BouncyCastle.Sharpen.NetCollections.From(identities, (Vector<object>)null);
	}

	private OfferedPsks(Vector<object> identities, Vector<object> binders, int bindersSize) {
		if (null == identities || identities.IsEmpty()) {
			throw new System.ArgumentException("'identities' cannot be null or empty");
		}
		if (null != binders && identities.Size() != binders.Size()) {
			throw new System.ArgumentException("'binders' must be the same length as 'identities' (or null)");
		}
		if ((null != binders) != (bindersSize >= 0)) {
			throw new System.ArgumentException("'bindersSize' must be >= 0 iff 'binders' are present");
		}
		this.identities = identities;
		this.binders = binders;
		this.bindersSize = bindersSize;
	}

	public virtual System.Collections.Generic.IList<System.Byte[]> Binders {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Byte[]>(binders);
		}
	}

	public virtual int BindersSize {
		get {
			return bindersSize;
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.PskIdentity> Identities {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.PskIdentity>(identities);
		}
	}

	public virtual int GetIndexOfIdentity(PskIdentity pskIdentity) {
		for (int i = 0, count = identities.Size(); i < count; ++i) {
			if (pskIdentity.Equals(identities.ElementAt(i))) {
				return i;
			}
		}
		return -1;
	}

	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		// identities
		{
			int lengthOfIdentitiesList = 0;
			for (int i = 0; i < identities.Size(); ++i) {
				PskIdentity identity = (PskIdentity)identities.ElementAt(i);
				lengthOfIdentitiesList += identity.EncodedLength;
			}
			TlsUtilities.CheckUint16(lengthOfIdentitiesList);
			TlsUtilities.WriteUint16(lengthOfIdentitiesList, output_);
			for (int i = 0; i < identities.Size(); ++i) {
				PskIdentity identity = (PskIdentity)identities.ElementAt(i);
				identity.Encode(output_);
			}
		}
		// binders
		if (null != binders) {
			int lengthOfBindersList = 0;
			for (int i = 0; i < binders.Size(); ++i) {
				byte[] binder = (byte[])binders.ElementAt(i);
				lengthOfBindersList += 1 + binder.Length;
			}
			TlsUtilities.CheckUint16(lengthOfBindersList);
			TlsUtilities.WriteUint16(lengthOfBindersList, output_);
			for (int i = 0; i < binders.Size(); ++i) {
				byte[] binder = (byte[])binders.ElementAt(i);
				TlsUtilities.WriteOpaque8(binder, output_);
			}
		}
	}

	/// <param name="isDTLS">
	/// whether the binders are for a DTLS 1.3 ClientHello, which selects the "dtls13" HKDF label prefix
	///               (RFC 9147 5.9) rather than TLS 1.3's "tls13 ".
	/// </param>
	internal static void EncodeBinders(OutputStream output, ITlsCrypto crypto, ITlsHandshakeHash handshakeHash, OfferedPsks.BindersConfig bindersConfig, bool isDTLS) {
		ITlsPsk[] psks = bindersConfig.m_psks;
		ITlsSecret[] earlySecrets = bindersConfig.m_earlySecrets;
		int expectedLengthOfBindersList = bindersConfig.m_bindersSize - 2;
		TlsUtilities.CheckUint16(expectedLengthOfBindersList);
		TlsUtilities.WriteUint16(expectedLengthOfBindersList, output);
		int lengthOfBindersList = 0;
		for (int i = 0; i < psks.Length; ++i) {
			ITlsPsk psk = psks[i];
			ITlsSecret earlySecret = earlySecrets[i];
			// TODO[tls13-psk] Handle resumption PSKs
			bool isExternalPSK = true;
			int pskCryptoHashAlgorithm = TlsCryptoUtilities.GetHashForPrf(psk.PrfAlgorithm);
			// TODO[tls13-psk] Cache the transcript hashes per algorithm to avoid duplicates for multiple PSKs
			ITlsHash hash = crypto.CreateHash(pskCryptoHashAlgorithm);
			handshakeHash.CopyBufferTo(new TlsHashOutputStream(hash));
			byte[] transcriptHash = hash.CalculateHash();
			byte[] binder = TlsUtilities.CalculatePSKBinder(crypto, isExternalPSK, pskCryptoHashAlgorithm, earlySecret, transcriptHash, isDTLS);
			lengthOfBindersList += 1 + binder.Length;
			TlsUtilities.WriteOpaque8(binder, output);
		}
		if (expectedLengthOfBindersList != lengthOfBindersList) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	internal static int GetBindersSize(ITlsPsk[] psks) {
		int lengthOfBindersList = 0;
		for (int i = 0; i < psks.Length; ++i) {
			ITlsPsk psk = psks[i];
			int prfAlgorithm = psk.PrfAlgorithm;
			int prfCryptoHashAlgorithm = TlsCryptoUtilities.GetHashForPrf(prfAlgorithm);
			lengthOfBindersList += 1 + TlsCryptoUtilities.GetHashOutputSize(prfCryptoHashAlgorithm);
		}
		TlsUtilities.CheckUint16(lengthOfBindersList);
		return 2 + lengthOfBindersList;
	}

	public static OfferedPsks Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		Vector<object> identities = new Vector<object>();
		{
			int totalLengthIdentities = TlsUtilities.ReadUint16(input_);
			if (totalLengthIdentities < 7) {
				throw new TlsFatalAlert(AlertDescription.decode_error);
			}
			byte[] identitiesData = TlsUtilities.ReadFully(totalLengthIdentities, input_);
			ByteArrayInputStream buf = new ByteArrayInputStream(identitiesData);
			do {
				PskIdentity identity = PskIdentity.Parse(buf);
				identities.Add(identity);
			} while (buf.Available() > 0);
		}
		Vector<object> binders = new Vector<object>();
		int totalLengthBinders = TlsUtilities.ReadUint16(input_);
		{
			if (totalLengthBinders < 33) {
				throw new TlsFatalAlert(AlertDescription.decode_error);
			}
			byte[] bindersData = TlsUtilities.ReadFully(totalLengthBinders, input_);
			ByteArrayInputStream buf = new ByteArrayInputStream(bindersData);
			do {
				byte[] binder = TlsUtilities.ReadOpaque8(buf, 32);
				binders.Add(binder);
			} while (buf.Available() > 0);
		}
		return new OfferedPsks(identities, binders, 2 + totalLengthBinders);
	}
}
