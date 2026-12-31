namespace Org.BouncyCastle.Utilities.IO.Pem;

using Org.BouncyCastle.Sharpen;

/// <summary>Class representing a PEM header (name, value) pair.</summary>
public partial class PemHeader {
	private string name;

	private string value;

	/// <summary>Base constructor.</summary>
	/// <param name="name">name of the header property.</param>
	/// <param name="value">value of the header property.</param>
	public PemHeader(string name, string value) {
		this.name = name;
		this.value = value;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual string Value {
		get {
			return value;
		}
	}

	public override int GetHashCode() {
		return GetHashCode(this.name) + 31 * GetHashCode(this.value);
	}

	public override bool Equals(object o) {
		if (!(o is PemHeader)) {
			return false;
		}
		PemHeader other = (PemHeader)o;
		return other == this || (IsEqual(this.name, other.name) && IsEqual(this.value, other.value));
	}

	private int GetHashCode(string s) {
		if (s == null) {
			return 1;
		}
		return s.GetHashCode();
	}

	private bool IsEqual(string s1, string s2) {
		if (ReferenceEquals(s1, s2)) {
			return true;
		}
		if (s1 == null || s2 == null) {
			return false;
		}
		return s1.Equals(s2);
	}
}
