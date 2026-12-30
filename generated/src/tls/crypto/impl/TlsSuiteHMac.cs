namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ContentType = Org.BouncyCastle.Tls.ContentType;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsHmac = Org.BouncyCastle.Tls.Crypto.TlsHmac;
using TlsMac = Org.BouncyCastle.Tls.Crypto.TlsMac;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/*
 * A generic TLS MAC implementation, acting as an HMAC based on some underlying Digest.
 */
public sealed partial class TlsSuiteHmac : TlsSuiteMac {
	private const long SEQUENCE_NUMBER_PLACEHOLDER = -1L;

	private static int GetMacSize(TlsCryptoParameters cryptoParams, TlsMac mac) {
		int macSize = mac.MacLength;
		if (cryptoParams.GetSecurityParametersHandshake().IsTruncatedHmac) {
			macSize = JavaMath.Min(macSize, 10);
		}
		return macSize;
	}

	private readonly TlsCryptoParameters m_cryptoParams;

	private readonly TlsHmac m_mac;

	private readonly int m_digestBlockSize;

	private readonly int m_digestOverhead;

	private readonly int m_macSize;

	/*
	 * Generate a new instance of a TlsMac.
	 *
	 * @param cryptoParams the TLS client context specific crypto parameters.
	 * @param mac  The MAC to use.
	 */
	public TlsSuiteHmac(TlsCryptoParameters cryptoParams, TlsHmac mac) {
		this.m_cryptoParams = cryptoParams;
		this.m_mac = mac;
		this.m_macSize = GetMacSize(cryptoParams, mac);
		this.m_digestBlockSize = mac.InternalBlockSize;
		// TODO This should check the actual algorithm, not assume based on the digest size
		if (TlsImplUtilities.IsSsl(cryptoParams) && mac.MacLength == 20) {
			/*
			 * NOTE: For the SSL 3.0 MAC with SHA-1, the secret + input pad is not block-aligned.
			 */
			this.m_digestOverhead = 4;
		}
		else {
			this.m_digestOverhead = m_digestBlockSize / 8;
		}
	}

	public int Size {
		get {
			return m_macSize;
		}
	}

	public byte[] CalculateMac(long seqNo, short type, byte[] connectionID, byte[] msg, int msgOff, int msgLen) {
		ProtocolVersion serverVersion = m_cryptoParams.ServerVersion;
		if (!Arrays.IsNullOrEmpty(connectionID)) {
			int cidLength = connectionID.Length;
			byte[] macHeader = new byte[23 + cidLength];
			TlsUtilities.WriteUint64(SEQUENCE_NUMBER_PLACEHOLDER, macHeader, 0);
			TlsUtilities.WriteUint8(ContentType.tls12_cid, macHeader, 8);
			TlsUtilities.WriteUint8(cidLength, macHeader, 9);
			TlsUtilities.WriteUint8(ContentType.tls12_cid, macHeader, 10);
			TlsUtilities.WriteVersion(serverVersion, macHeader, 11);
			TlsUtilities.WriteUint64(seqNo, macHeader, 13);
			JavaSystem.Arraycopy(connectionID, 0, macHeader, 21, cidLength);
			TlsUtilities.WriteUint16(msgLen, macHeader, 21 + cidLength);
			m_mac.Update(macHeader, 0, macHeader.Length);
		}
		else {
			byte[] macHeader = new byte[13];
			TlsUtilities.WriteUint64(seqNo, macHeader, 0);
			TlsUtilities.WriteUint8(type, macHeader, 8);
			TlsUtilities.WriteVersion(serverVersion, macHeader, 9);
			TlsUtilities.WriteUint16(msgLen, macHeader, 11);
			m_mac.Update(macHeader, 0, macHeader.Length);
		}
		m_mac.Update(msg, msgOff, msgLen);
		return Truncate(m_mac.CalculateMac());
	}

	public byte[] CalculateMacConstantTime(long seqNo, short type, byte[] connectionID, byte[] msg, int msgOff, int msgLen, int fullLength, byte[] dummyData) {
		/*
		 * Actual MAC only calculated on 'length' bytes...
		 */
		byte[] result = CalculateMac(seqNo, type, connectionID, msg, msgOff, msgLen);
		/*
		 * ...but ensure a constant number of complete digest blocks are processed (as many as would
		 * be needed for 'fullLength' bytes of input).
		 */
		int headerLength = GetHeaderLength(connectionID);
		// How many extra full blocks do we need to calculate?
		int extra = GetDigestBlockCount(headerLength + fullLength) - GetDigestBlockCount(headerLength + msgLen);
		while (--extra >= 0) {
			m_mac.Update(dummyData, 0, m_digestBlockSize);
		}
		// One more byte in case the implementation is "lazy" about processing blocks
		m_mac.Update(dummyData, 0, 1);
		m_mac.Reset();
		return result;
	}

	private int GetDigestBlockCount(int inputLength) {
		// NOTE: The input pad for HMAC is always a full digest block
		// NOTE: This calculation assumes a minimum of 1 pad byte
		return (inputLength + m_digestOverhead) / m_digestBlockSize;
	}

	private int GetHeaderLength(byte[] connectionID) {
		if (TlsImplUtilities.IsSsl(m_cryptoParams)) {
			return 11;
		}
		else if (!Arrays.IsNullOrEmpty(connectionID)) {
			return 23 + connectionID.Length;
		}
		else {
			return 13;
		}
	}

	private byte[] Truncate(byte[] bs) {
		if (bs.Length <= m_macSize) {
			return bs;
		}
		return Arrays.CopyOf(bs, m_macSize);
	}
}
