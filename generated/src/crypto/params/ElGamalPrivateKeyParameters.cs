namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class ElGamalPrivateKeyParameters : ElGamalKeyParameters, Destroyable {
	private BigInteger x;

	private volatile bool destroyed;

	private int destroyedHashCode;

	public ElGamalPrivateKeyParameters(BigInteger x, ElGamalParameters @params) : base(true, @params) {
		this.x = x;
	}

	public virtual BigInteger X {
		get {
			BigInteger value = x;
			// the null check catches a destroy() in progress whose flag write is not yet visible;
			// as BigInteger is immutable a non-null snapshot is always the intact pre-destroy value.
			if (destroyed || value == null) {
				throw new System.InvalidOperationException("key destroyed");
			}
			return value;
		}
	}

	public override bool Equals(object obj) {
		if ((object)obj == (object)this) {
			return true;
		}
		if (!(obj is ElGamalPrivateKeyParameters)) {
			return false;
		}
		ElGamalPrivateKeyParameters pKey = (ElGamalPrivateKeyParameters)obj;
		BigInteger thisX = this.x;
		BigInteger otherX = pKey.x;
		// a destroyed key no longer exposes its value, so it is only equal to itself.
		if (destroyed || pKey.destroyed || thisX == null || otherX == null) {
			return false;
		}
		if (!otherX.Equals(thisX)) {
			return false;
		}
		return base.Equals(obj);
	}

	public override int GetHashCode() {
		lock (this) {
			BigInteger value = x;
			if (value == null) {
				return destroyedHashCode;
			}
			ElGamalParameters @params = Parameters;
			BigInteger y = @params.G.ModPow(value, @params.P);
			return y.GetHashCode() ^ base.GetHashCode();
		}
	}

	/// <summary>Destroy this object, dropping its reference to the private value.</summary>
	/// <remarks>
	/// As <c>BigInteger</c> is immutable the private value cannot be zeroized in place;
	/// destruction drops the internal reference so the value becomes unreachable (cleared on
	/// garbage collection). The (public) domain parameters are retained. After destruction
	/// <see cref="ElGamalPrivateKeyParameters.X"/> throws <c>IllegalStateException</c>, <see cref="ElGamalPrivateKeyParameters.GetHashCode"/> retains its
	/// pre-destruction value and the object is equal only to itself.
	/// </remarks>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				// freeze the hash before the private value is dropped, so hash containers holding
				// this key keep working.
				try {
					this.destroyedHashCode = GetHashCode();
				}
				catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
					this.destroyedHashCode = -1;
				}
				destroyed = true;
				this.x = null;
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}
}
