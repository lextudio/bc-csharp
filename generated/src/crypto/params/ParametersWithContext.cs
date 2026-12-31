namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class ParametersWithContext : ICipherParameters {
	private ICipherParameters parameters;

	private byte[] context;

	public ParametersWithContext(ICipherParameters parameters, byte[] context) {
		if (context == null) {
			throw new System.ArgumentNullException(null, "'context' cannot be null");
		}
		this.parameters = parameters;
		this.context = Arrays.Clone(context);
	}

	public virtual void CopyContextTo(byte[] buf, int off, int len) {
		if (context.Length != len) {
			throw new System.ArgumentException("len");
		}
		JavaSystem.Arraycopy(context, 0, buf, off, len);
	}

	public virtual byte[] Context {
		get {
			return Arrays.Clone(context);
		}
	}

	public virtual int ContextLength {
		get {
			return context.Length;
		}
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
