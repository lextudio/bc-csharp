namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;
using NtruParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruParameterSet;
using Ntruhps2048509 = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.Ntruhps2048509;
using Ntruhps2048677 = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.Ntruhps2048677;
using Ntruhps40961229 = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.Ntruhps40961229;
using Ntruhps4096821 = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.Ntruhps4096821;
using Ntruhrss1373 = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.Ntruhrss1373;
using Ntruhrss701 = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.Ntruhrss701;

/// <summary>NTRU cipher parameter sets</summary>
public partial class NtruParameters : IKemParameters {
	/// <summary>NTRU-HPS parameter set with n = 509 and q = 2048.</summary>
	public static readonly NtruParameters NtruHps2048509 = new NtruParameters("ntruhps2048509", new Ntruhps2048509());

	/// <summary>NTRU-HPS parameter set with n = 677 and q = 2048.</summary>
	public static readonly NtruParameters NtruHps2048677 = new NtruParameters("ntruhps2048677", new Ntruhps2048677());

	/// <summary>NTRU-HPS parameter set with n = 821 and q = 4096.</summary>
	public static readonly NtruParameters NtruHps4096821 = new NtruParameters("ntruhps4096821", new Ntruhps4096821());

	/// <summary>NTRU-HPS parameter set with n = 1229 and q = 4096.</summary>
	public static readonly NtruParameters NtruHps40961229 = new NtruParameters("ntruhps40961229", new Ntruhps40961229());

	/// <summary>NTRU-HRSS parameter set with n = 701.</summary>
	public static readonly NtruParameters NtruHrss701 = new NtruParameters("ntruhrss701", new Ntruhrss701());

	/// <summary>NTRU-HRSS parameter set with n = 1373.</summary>
	public static readonly NtruParameters NtruHrss1373 = new NtruParameters("ntruhrss1373", new Ntruhrss1373());

	private readonly string name;

	private readonly NtruParameterSet parameterSet;

	private NtruParameters(string name, NtruParameterSet parameterSet) {
		this.name = name;
		this.parameterSet = parameterSet;
	}

	public virtual int EncapsulationLength {
		get {
			return GetParameterSet().NtruCiphertextBytes();
		}
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	internal virtual NtruParameterSet GetParameterSet() {
		return parameterSet;
	}

	internal virtual int GetPrivateKeyLength() {
		return GetParameterSet().NtruSecretKeyBytes();
	}

	internal virtual int GetPublicKeyLength() {
		return GetParameterSet().NtruPublicKeyBytes();
	}

	public virtual int DefaultKeySize {
		get {
			return parameterSet.SharedKeyBytes() * 8;
		}
	}
}
