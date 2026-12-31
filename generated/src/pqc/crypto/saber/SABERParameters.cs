namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

public partial class SaberParameters : IKemParameters {
	public static readonly SaberParameters lightsaberkem128r3 = new SaberParameters("lightsaberkem128r3", 2, 128, false, false);

	public static readonly SaberParameters saberkem128r3 = new SaberParameters("saberkem128r3", 3, 128, false, false);

	public static readonly SaberParameters firesaberkem128r3 = new SaberParameters("firesaberkem128r3", 4, 128, false, false);

	public static readonly SaberParameters lightsaberkem192r3 = new SaberParameters("lightsaberkem192r3", 2, 192, false, false);

	public static readonly SaberParameters saberkem192r3 = new SaberParameters("saberkem192r3", 3, 192, false, false);

	public static readonly SaberParameters firesaberkem192r3 = new SaberParameters("firesaberkem192r3", 4, 192, false, false);

	public static readonly SaberParameters lightsaberkem256r3 = new SaberParameters("lightsaberkem256r3", 2, 256, false, false);

	public static readonly SaberParameters saberkem256r3 = new SaberParameters("saberkem256r3", 3, 256, false, false);

	public static readonly SaberParameters firesaberkem256r3 = new SaberParameters("firesaberkem256r3", 4, 256, false, false);

	public static readonly SaberParameters lightsaberkem90sr3 = new SaberParameters("lightsaberkem90sr3", 2, 256, true, false);

	public static readonly SaberParameters saberkem90sr3 = new SaberParameters("saberkem90sr3", 3, 256, true, false);

	public static readonly SaberParameters firesaberkem90sr3 = new SaberParameters("firesaberkem90sr3", 4, 256, true, false);

	public static readonly SaberParameters ulightsaberkemr3 = new SaberParameters("ulightsaberkemr3", 2, 256, false, true);

	public static readonly SaberParameters usaberkemr3 = new SaberParameters("usaberkemr3", 3, 256, false, true);

	public static readonly SaberParameters ufiresaberkemr3 = new SaberParameters("ufiresaberkemr3", 4, 256, false, true);

	public static readonly SaberParameters ulightsaberkem90sr3 = new SaberParameters("ulightsaberkem90sr3", 2, 256, true, true);

	public static readonly SaberParameters usaberkem90sr3 = new SaberParameters("usaberkem90sr3", 3, 256, true, true);

	public static readonly SaberParameters ufiresaberkem90sr3 = new SaberParameters("ufiresaberkem90sr3", 4, 256, true, true);

	private readonly string name;

	private readonly int l;

	private readonly int defaultKeySize;

	private readonly SaberEngine engine;

	public SaberParameters(string name, int l, int defaultKeySize, bool usingAes, bool usingEffectiveMasking) {
		this.name = name;
		this.l = l;
		this.defaultKeySize = defaultKeySize;
		this.engine = new SaberEngine(l, defaultKeySize, usingAes, usingEffectiveMasking);
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int L {
		get {
			return l;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	public virtual SaberEngine Engine {
		get {
			return engine;
		}
	}
}
