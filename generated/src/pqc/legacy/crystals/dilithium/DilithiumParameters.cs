namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DilithiumParameters {
	public static readonly DilithiumParameters Dilithium2 = new DilithiumParameters("dilithium2", 2, false);

	public static readonly DilithiumParameters Dilithium3 = new DilithiumParameters("dilithium3", 3, false);

	public static readonly DilithiumParameters Dilithium5 = new DilithiumParameters("dilithium5", 5, false);

	private readonly int k;

	private readonly string name;

	/// <remarks>Deprecated. obsolete to be removed</remarks>
	private readonly bool usingAES;

	// or shake
	private DilithiumParameters(string name, int k, bool usingAES) {
		this.name = name;
		this.k = k;
		this.usingAES = usingAES;
	}

	internal virtual DilithiumEngine GetEngine(SecureRandom random) {
		return new DilithiumEngine(k, random, usingAES);
	}

	public virtual string Name {
		get {
			return name;
		}
	}
}
