namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AbstractTlsCrypto = Org.BouncyCastle.Tls.Crypto.Impl.AbstractTlsCrypto;
using AbstractTlsSecret = Org.BouncyCastle.Tls.Crypto.Impl.AbstractTlsSecret;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using PrfAlgorithm = Org.BouncyCastle.Tls.PrfAlgorithm;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/// <summary>
/// BC light-weight support class for handling TLS secrets and deriving key material and other secrets from them.
/// </summary>
public partial class BcTlsSecret : AbstractTlsSecret {
	public static BcTlsSecret Convert(BcTlsCrypto crypto, ITlsSecret secret) {
		if (secret is BcTlsSecret) {
			return (BcTlsSecret)secret;
		}
		if (secret is AbstractTlsSecret) {
			AbstractTlsSecret abstractTlsSecret = (AbstractTlsSecret)secret;
			return crypto.AdoptLocalSecret(AbstractTlsSecret.CopyData(abstractTlsSecret));
		}
		throw new System.ArgumentException("unrecognized TlsSecret - cannot copy data: " + secret.GetType().GetName());
	}

	// SSL3 magic mix constants ("A", "BB", "CCC", ...)
	private static readonly byte[] SSL3_CONST = GenerateSSL3Constants();

	private static byte[] GenerateSSL3Constants() {
		int n = 15;
		byte[] result = new byte[n * (n + 1) / 2];
		int pos = 0;
		for (int i = 0; i < n; ++i) {
			byte b = (byte)('A' + i);
			for (int j = 0; j <= i; ++j) {
				result[pos++] = b;
			}
		}
		return result;
	}

	protected readonly BcTlsCrypto m_crypto;

	public BcTlsSecret(BcTlsCrypto crypto, byte[] data) : base(data) {
		this.m_crypto = crypto;
	}

	public override ITlsSecret DeriveUsingPrf(int prfAlgorithm, string label, byte[] seed, int length) {
		lock (this) {
			CheckAlive();
			try {
				switch (prfAlgorithm) {
				case PrfAlgorithm.tls13_hkdf_sha256:
					return TlsCryptoUtilities.HkdfExpandLabel(this, CryptoHashAlgorithm.sha256, label, seed, length);
				case PrfAlgorithm.tls13_hkdf_sha384:
					return TlsCryptoUtilities.HkdfExpandLabel(this, CryptoHashAlgorithm.sha384, label, seed, length);
				case PrfAlgorithm.tls13_hkdf_sm3:
					return TlsCryptoUtilities.HkdfExpandLabel(this, CryptoHashAlgorithm.sm3, label, seed, length);
				default:
					return m_crypto.AdoptLocalSecret(Prf(prfAlgorithm, label, seed, length));
				}
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				throw new Org.BouncyCastle.Sharpen.RuntimeException(Throwables.TextOf(e), e);
			}
		}
	}

	public override ITlsSecret HkdfExpand(int cryptoHashAlgorithm, byte[] info, int length) {
		lock (this) {
			if (length < 1) {
				return m_crypto.AdoptLocalSecret(TlsUtilities.EmptyBytes);
			}
			int hashLen = TlsCryptoUtilities.GetHashOutputSize(cryptoHashAlgorithm);
			if (length > (255 * hashLen)) {
				throw new System.ArgumentException("'length' must be <= 255 * (output size of 'hashAlgorithm')");
			}
			CheckAlive();
			byte[] prk = m_data;
			HMac hmac = new HMac(m_crypto.CreateDigest(cryptoHashAlgorithm));
			hmac.Init(new KeyParameter(prk));
			byte[] okm = new byte[length];
			byte[] t = new byte[hashLen];
			byte counter = 0x00;
			int pos = 0;
			for (; ; ) {
				hmac.BlockUpdate(info, 0, info.Length);
				hmac.Update((byte)(++counter));
				hmac.DoFinal(t, 0);
				int remaining = length - pos;
				if (remaining <= hashLen) {
					JavaSystem.Arraycopy(t, 0, okm, pos, remaining);
					break;
				}
				JavaSystem.Arraycopy(t, 0, okm, pos, hashLen);
				pos += hashLen;
				hmac.BlockUpdate(t, 0, t.Length);
			}
			return m_crypto.AdoptLocalSecret(okm);
		}
	}

	public override ITlsSecret HkdfExtract(int cryptoHashAlgorithm, ITlsSecret ikm) {
		lock (this) {
			CheckAlive();
			byte[] salt = m_data;
			this.m_data = null;
			HMac hmac = new HMac(m_crypto.CreateDigest(cryptoHashAlgorithm));
			hmac.Init(new KeyParameter(salt));
			Convert(m_crypto, ikm).UpdateMac(hmac);
			byte[] prk = new byte[hmac.GetMacSize()];
			hmac.DoFinal(prk, 0);
			return m_crypto.AdoptLocalSecret(prk);
		}
	}

	protected override AbstractTlsCrypto Crypto {
		get {
			return m_crypto;
		}
	}

	protected virtual void HmacHash(int cryptoHashAlgorithm, byte[] secret, int secretOff, int secretLen, byte[] seed, byte[] output) {
		IDigest digest = m_crypto.CreateDigest(cryptoHashAlgorithm);
		HMac hmac = new HMac(digest);
		hmac.Init(new KeyParameter(secret, secretOff, secretLen));
		byte[] a = seed;
		int macSize = hmac.GetMacSize();
		byte[] b1 = new byte[macSize];
		byte[] b2 = new byte[macSize];
		int pos = 0;
		while (pos < output.Length) {
			hmac.BlockUpdate(a, 0, a.Length);
			hmac.DoFinal(b1, 0);
			a = b1;
			hmac.BlockUpdate(a, 0, a.Length);
			hmac.BlockUpdate(seed, 0, seed.Length);
			hmac.DoFinal(b2, 0);
			JavaSystem.Arraycopy(b2, 0, output, pos, JavaMath.Min(macSize, output.Length - pos));
			pos += macSize;
		}
	}

	protected virtual byte[] Prf(int prfAlgorithm, string label, byte[] seed, int length) {
		if (PrfAlgorithm.ssl_prf_legacy == prfAlgorithm) {
			return Prf_Ssl(seed, length);
		}
		byte[] labelSeed = Arrays.Concatenate(global::Org.BouncyCastle.Utilities.Strings.ToByteArray(label), seed);
		if (PrfAlgorithm.tls_prf_legacy == prfAlgorithm) {
			return Prf_1_0(labelSeed, length);
		}
		return Prf_1_2(prfAlgorithm, labelSeed, length);
	}

	protected virtual byte[] Prf_Ssl(byte[] seed, int length) {
		IDigest md5 = m_crypto.CreateDigest(CryptoHashAlgorithm.md5);
		IDigest sha1 = m_crypto.CreateDigest(CryptoHashAlgorithm.sha1);
		int md5Size = md5.GetDigestSize();
		int sha1Size = sha1.GetDigestSize();
		byte[] tmp = new byte[JavaMath.Max(md5Size, sha1Size)];
		byte[] result = new byte[length];
		int constLen = 1;
		int constPos = 0;
		int resultPos = 0;
		while (resultPos < length) {
			sha1.BlockUpdate(SSL3_CONST, constPos, constLen);
			constPos += constLen++;
			sha1.BlockUpdate(m_data, 0, m_data.Length);
			sha1.BlockUpdate(seed, 0, seed.Length);
			sha1.DoFinal(tmp, 0);
			md5.BlockUpdate(m_data, 0, m_data.Length);
			md5.BlockUpdate(tmp, 0, sha1Size);
			int remaining = length - resultPos;
			if (remaining < md5Size) {
				md5.DoFinal(tmp, 0);
				JavaSystem.Arraycopy(tmp, 0, result, resultPos, remaining);
				resultPos += remaining;
			}
			else {
				md5.DoFinal(result, resultPos);
				resultPos += md5Size;
			}
		}
		return result;
	}

	protected virtual byte[] Prf_1_0(byte[] labelSeed, int length) {
		int s_half = (m_data.Length + 1) / 2;
		byte[] b1 = new byte[length];
		HmacHash(CryptoHashAlgorithm.md5, m_data, 0, s_half, labelSeed, b1);
		byte[] b2 = new byte[length];
		HmacHash(CryptoHashAlgorithm.sha1, m_data, m_data.Length - s_half, s_half, labelSeed, b2);
		for (int i = 0; i < length; i++) {
			b1[i] ^= b2[i];
		}
		return b1;
	}

	protected virtual byte[] Prf_1_2(int prfAlgorithm, byte[] labelSeed, int length) {
		int cryptoHashAlgorithm = TlsCryptoUtilities.GetHashForPrf(prfAlgorithm);
		byte[] result = new byte[length];
		HmacHash(cryptoHashAlgorithm, m_data, 0, m_data.Length, labelSeed, result);
		return result;
	}

	protected virtual void UpdateMac(IMac mac) {
		lock (this) {
			CheckAlive();
			mac.BlockUpdate(m_data, 0, m_data.Length);
		}
	}
}
