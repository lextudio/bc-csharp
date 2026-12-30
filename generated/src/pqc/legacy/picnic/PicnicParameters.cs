namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class PicnicParameters : ICipherParameters {
	internal partial class L1Constants {
		internal static readonly LowmcConstantsL1 Instance = new LowmcConstantsL1();
	}

	internal partial class L3Constants {
		internal static readonly LowmcConstantsL3 Instance = new LowmcConstantsL3();
	}

	internal partial class L5Constants {
		internal static readonly LowmcConstantsL5 Instance = new LowmcConstantsL5();
	}

	public static readonly PicnicParameters picnicl1fs = new PicnicParameters("picnicl1fs", 1);

	public static readonly PicnicParameters picnicl1ur = new PicnicParameters("picnicl1ur", 2);

	public static readonly PicnicParameters picnicl3fs = new PicnicParameters("picnicl3fs", 3);

	public static readonly PicnicParameters picnicl3ur = new PicnicParameters("picnicl3ur", 4);

	public static readonly PicnicParameters picnicl5fs = new PicnicParameters("picnicl5fs", 5);

	public static readonly PicnicParameters picnicl5ur = new PicnicParameters("picnicl5ur", 6);

	public static readonly PicnicParameters picnic3l1 = new PicnicParameters("picnic3l1", 7);

	public static readonly PicnicParameters picnic3l3 = new PicnicParameters("picnic3l3", 8);

	public static readonly PicnicParameters picnic3l5 = new PicnicParameters("picnic3l5", 9);

	public static readonly PicnicParameters picnicl1full = new PicnicParameters("picnicl1full", 10);

	public static readonly PicnicParameters picnicl3full = new PicnicParameters("picnicl3full", 11);

	public static readonly PicnicParameters picnicl5full = new PicnicParameters("picnicl5full", 12);

	//todo add all parameter sets
	private readonly string name;

	private readonly int param;

	private PicnicParameters(string name, int param) {
		this.name = name;
		this.param = param;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	internal virtual PicnicEngine GetEngine() {
		switch (param) {
		case 1:
		case 2:
		case 7:
		case 10:
			return new PicnicEngine(param, PicnicParameters.L1Constants.Instance);
		case 3:
		case 4:
		case 8:
		case 11:
			return new PicnicEngine(param, PicnicParameters.L3Constants.Instance);
		case 12:
		case 5:
		case 6:
		case 9:
			return new PicnicEngine(param, PicnicParameters.L5Constants.Instance);
		default:
			return null;
		}
	}
}
