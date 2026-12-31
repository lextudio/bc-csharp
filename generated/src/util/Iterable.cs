namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>Utility class to allow use of Iterable feature in JDK 1.5+</summary>
public partial interface IIterable<T> : Iterable<T> {
}

public sealed class IIterableLambda<T>(System.Func<Iterator<T>> body) : IIterable<T> {
	public Iterator<T> Iterator() {
		return body();
	}
}
