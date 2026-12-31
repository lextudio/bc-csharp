namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class DilithiumPrivateKeyParameters : DilithiumKeyParameters {
	internal readonly byte[] rho;

	internal readonly byte[] k;

	internal readonly byte[] tr;

	internal readonly byte[] s1;

	internal readonly byte[] s2;

	internal readonly byte[] t0;

	private readonly byte[] t1;

	public DilithiumPrivateKeyParameters(DilithiumParameters @params, byte[] rho, byte[] K, byte[] tr, byte[] s1, byte[] s2, byte[] t0, byte[] t1) : base(true, @params) {
		this.rho = Arrays.Clone(rho);
		this.k = Arrays.Clone(K);
		this.tr = Arrays.Clone(tr);
		this.s1 = Arrays.Clone(s1);
		this.s2 = Arrays.Clone(s2);
		this.t0 = Arrays.Clone(t0);
		this.t1 = Arrays.Clone(t1);
	}

	public DilithiumPrivateKeyParameters(DilithiumParameters @params, byte[] encoding, DilithiumPublicKeyParameters pubKey) : base(true, @params) {
		DilithiumEngine eng = @params.GetEngine(null);
		if (encoding.Length != eng.CryptoSecretKeyBytes) {
			throw new System.ArgumentException("'encoding' has invalid length");
		}
		int index = 0;
		this.rho = Arrays.CopyOfRange(encoding, 0, DilithiumEngine.SeedBytes);
		index += DilithiumEngine.SeedBytes;
		this.k = Arrays.CopyOfRange(encoding, index, index + DilithiumEngine.SeedBytes);
		index += DilithiumEngine.SeedBytes;
		this.tr = Arrays.CopyOfRange(encoding, index, index + DilithiumEngine.TrBytes);
		index += DilithiumEngine.TrBytes;
		int delta = eng.GetDilithiumL() * eng.GetDilithiumPolyEtaPackedBytes();
		this.s1 = Arrays.CopyOfRange(encoding, index, index + delta);
		index += delta;
		delta = eng.GetDilithiumK() * eng.GetDilithiumPolyEtaPackedBytes();
		this.s2 = Arrays.CopyOfRange(encoding, index, index + delta);
		index += delta;
		delta = eng.GetDilithiumK() * DilithiumEngine.DilithiumPolyT0PackedBytes;
		this.t0 = Arrays.CopyOfRange(encoding, index, index + delta);
		index += delta;
		if (pubKey != null) {
			this.t1 = pubKey.T1;
		}
		else {
			this.t1 = null;
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(new byte[][] { rho, k, tr, s1, s2, t0 });
		}
	}

	public virtual byte[] K {
		get {
			return Arrays.Clone(k);
		}
	}

	/// <remarks>Deprecated. Use <see cref="DilithiumPrivateKeyParameters.Encoded"/> instead.</remarks>
	public virtual byte[] PrivateKey {
		get {
			return Encoded;
		}
	}

	public virtual byte[] PublicKey {
		get {
			return DilithiumPublicKeyParameters.GetEncoded(rho, t1);
		}
	}

	public virtual DilithiumPublicKeyParameters PublicKeyParameters {
		get {
			return new DilithiumPublicKeyParameters(Parameters, rho, t1);
		}
	}

	public virtual byte[] Rho {
		get {
			return Arrays.Clone(rho);
		}
	}

	public virtual byte[] S1 {
		get {
			return Arrays.Clone(s1);
		}
	}

	public virtual byte[] S2 {
		get {
			return Arrays.Clone(s2);
		}
	}

	public virtual byte[] T0 {
		get {
			return Arrays.Clone(t0);
		}
	}

	public virtual byte[] T1 {
		get {
			return Arrays.Clone(t1);
		}
	}

	public virtual byte[] Tr {
		get {
			return Arrays.Clone(tr);
		}
	}
}
