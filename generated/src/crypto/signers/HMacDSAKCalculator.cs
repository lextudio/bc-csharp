namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>A deterministic K calculator based on the algorithm in section 3.2 of RFC 6979.</summary>
public partial class HMacDsaKCalculator : IDsaKCalculator {
	private readonly HMac hMac;

	private readonly byte[] K;

	private readonly byte[] V;

	private BigInteger n;

	/// <summary>Base constructor.</summary>
	/// <param name="digest">digest to build the HMAC on.</param>
	public HMacDsaKCalculator(IDigest digest) {
		this.hMac = new HMac(digest);
		int macSize = hMac.GetMacSize();
		this.V = new byte[macSize];
		this.K = new byte[macSize];
	}

	public virtual bool IsDeterministic {
		get {
			return true;
		}
	}

	public virtual void Init(BigInteger n, SecureRandom random) {
		throw new System.InvalidOperationException("Operation not supported");
	}

	public virtual void Init(BigInteger n, BigInteger d, byte[] message) {
		this.n = n;
		BigInteger mInt = BitsToInt(message);
		if (mInt.CompareTo(n) >= 0) {
			mInt = mInt.Subtract(n);
		}
		int size = BigIntegers.GetUnsignedByteLength(n);
		byte[] x = BigIntegers.AsUnsignedByteArray(size, d);
		byte[] m = BigIntegers.AsUnsignedByteArray(size, mInt);
		Arrays.Fill(K, unchecked((byte)(0x00)));
		Arrays.Fill(V, unchecked((byte)(0x01)));
		hMac.Init(new KeyParameter(K));
		hMac.BlockUpdate(V, 0, V.Length);
		hMac.Update(unchecked((byte)(0x00)));
		hMac.BlockUpdate(x, 0, x.Length);
		hMac.BlockUpdate(m, 0, m.Length);
		InitAdditionalInput0(hMac);
		hMac.DoFinal(K, 0);
		hMac.Init(new KeyParameter(K));
		hMac.BlockUpdate(V, 0, V.Length);
		hMac.DoFinal(V, 0);
		hMac.BlockUpdate(V, 0, V.Length);
		hMac.Update(unchecked((byte)(0x01)));
		hMac.BlockUpdate(x, 0, x.Length);
		hMac.BlockUpdate(m, 0, m.Length);
		InitAdditionalInput1(hMac);
		hMac.DoFinal(K, 0);
		hMac.Init(new KeyParameter(K));
		hMac.BlockUpdate(V, 0, V.Length);
		hMac.DoFinal(V, 0);
		Arrays.Clear(x);
	}

	public virtual BigInteger NextK() {
		byte[] t = new byte[BigIntegers.GetUnsignedByteLength(n)];
		for (; ; ) {
			int tOff = 0;
			while (tOff < t.Length) {
				hMac.BlockUpdate(V, 0, V.Length);
				hMac.DoFinal(V, 0);
				int len = JavaMath.Min(t.Length - tOff, V.Length);
				JavaSystem.Arraycopy(V, 0, t, tOff, len);
				tOff += len;
			}
			BigInteger k = BitsToInt(t);
			if (k.Signum() > 0 && k.CompareTo(n) < 0) {
				Arrays.Clear(t);
				return k;
			}
			hMac.BlockUpdate(V, 0, V.Length);
			hMac.Update(unchecked((byte)(0x00)));
			hMac.DoFinal(K, 0);
			hMac.Init(new KeyParameter(K));
			hMac.BlockUpdate(V, 0, V.Length);
			hMac.DoFinal(V, 0);
		}
	}

	/// <summary>Supply additional input to HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1)).</summary>
	/// <param name="hmac0">the <see cref="HMac"/> to which the additional input should be added.</param>
	/// <remarks>
	/// <para>
	/// RFC 6979 3.6. Additional data may be added to the input of HMAC [..]. A use case may be a protocol that
	/// requires a non-deterministic signature algorithm on a system that does not have access to a
	/// high-quality random source. It suffices that the additional data [..] is non-repeating (e.g., a
	/// signature counter or a monotonic clock) to ensure "random-looking" signatures are indistinguishable, in
	/// a cryptographic way, from plain (EC)DSA signatures.
	/// </para><para>
	/// By default there is no additional input. Override this method to supply additional input, bearing in
	/// mind that this calculator may be used for many signatures.</para>
	/// </remarks>
	protected virtual void InitAdditionalInput0(HMac hmac0) {
	}

	/// <summary>Supply additional input to HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1)).</summary>
	/// <param name="hmac1">the <see cref="HMac"/> to which the additional input should be added.</param>
	/// <remarks>Refer to comments for <see cref="HMacDsaKCalculator.InitAdditionalInput0"/>.</remarks>
	protected virtual void InitAdditionalInput1(HMac hmac1) {
	}

	private BigInteger BitsToInt(byte[] t) {
		int blen = t.Length * 8;
		int qlen = n.BitLength();
		BigInteger v = BigIntegers.FromUnsignedByteArray(t);
		if (blen > qlen) {
			v = v.ShiftRight(blen - qlen);
		}
		return v;
	}
}
