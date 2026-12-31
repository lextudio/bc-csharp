namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Mutable class for building ASN.1 constructed objects such as SETs or SEQUENCEs.</summary>
public partial class Asn1EncodableVector {
	internal static readonly Asn1Encodable[] EMPTY_ELEMENTS = new Asn1Encodable[0];

	private const int DEFAULT_CAPACITY = 10;

	private Asn1Encodable[] elements;

	private int elementCount;

	private bool copyOnWrite;

	public Asn1EncodableVector() : this(DEFAULT_CAPACITY) {
	}

	public Asn1EncodableVector(int initialCapacity) {
		if (initialCapacity < 0) {
			throw new System.ArgumentException("'initialCapacity' must not be negative");
		}
		this.elements = (initialCapacity == 0) ? EMPTY_ELEMENTS : new Asn1Encodable[initialCapacity];
		this.elementCount = 0;
		this.copyOnWrite = false;
	}

	public virtual void Add(Asn1Encodable element) {
		if (null == element) {
			throw new System.ArgumentNullException(null, "'element' cannot be null");
		}
		int capacity = elements.Length;
		int minCapacity = elementCount + 1;
		if ((minCapacity > capacity) | copyOnWrite) {
			Reallocate(minCapacity);
		}
		this.elements[elementCount] = element;
		this.elementCount = minCapacity;
	}

	public virtual void AddOptional(Asn1Encodable element) {
		if (element != null) {
			this.Add(element);
		}
	}

	public virtual void AddAll(Asn1Encodable[] others) {
		if (null == others) {
			throw new System.ArgumentNullException(null, "'others' cannot be null");
		}
		DoAddAll(others, "'others' elements cannot be null");
	}

	public virtual void AddAll(Asn1EncodableVector other) {
		if (null == other) {
			throw new System.ArgumentNullException(null, "'other' cannot be null");
		}
		DoAddAll(other.elements, "'other' elements cannot be null");
	}

	private void DoAddAll(Asn1Encodable[] others, string nullMsg) {
		int otherElementCount = others.Length;
		if (otherElementCount < 1) {
			return;
		}
		int capacity = elements.Length;
		int minCapacity = elementCount + otherElementCount;
		if ((minCapacity > capacity) | copyOnWrite) {
			Reallocate(minCapacity);
		}
		int i = 0;
		do {
			Asn1Encodable otherElement = others[i];
			if (null == otherElement) {
				throw new System.ArgumentNullException(null, nullMsg);
			}
			this.elements[elementCount + i] = otherElement;
		} while (++i < otherElementCount);
		this.elementCount = minCapacity;
	}

	/// <summary>Return the object at position i in this vector.</summary>
	/// <param name="i">the index of the object of interest.</param>
	/// <returns>the object at position i.</returns>
	public virtual Asn1Encodable Get(int i) {
		if (i >= elementCount) {
			throw new System.IndexOutOfRangeException(i + " >= " + elementCount);
		}
		return elements[i];
	}

	/// <summary>Return the size of the vector.</summary>
	/// <returns>the object count in the vector.</returns>
	public virtual int Count {
		get {
			return elementCount;
		}
	}

	internal virtual Asn1Encodable[] CopyElements() {
		if (0 == elementCount) {
			return EMPTY_ELEMENTS;
		}
		Asn1Encodable[] copy = new Asn1Encodable[elementCount];
		JavaSystem.Arraycopy(elements, 0, copy, 0, elementCount);
		return copy;
	}

	internal virtual Asn1Encodable[] TakeElements() {
		if (0 == elementCount) {
			return EMPTY_ELEMENTS;
		}
		if (elements.Length == elementCount) {
			this.copyOnWrite = true;
			return elements;
		}
		Asn1Encodable[] copy = new Asn1Encodable[elementCount];
		JavaSystem.Arraycopy(elements, 0, copy, 0, elementCount);
		return copy;
	}

	private void Reallocate(int minCapacity) {
		int oldCapacity = elements.Length;
		int newCapacity = JavaMath.Max(oldCapacity, minCapacity + (minCapacity >> 1));
		Asn1Encodable[] copy = new Asn1Encodable[newCapacity];
		JavaSystem.Arraycopy(elements, 0, copy, 0, elementCount);
		this.elements = copy;
		this.copyOnWrite = false;
	}

	internal static Asn1Encodable[] CloneElements(Asn1Encodable[] elements) {
		return elements.Length < 1 ? EMPTY_ELEMENTS : (Asn1Encodable[])((Asn1Encodable[])elements.Clone());
	}
}
