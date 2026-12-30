using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1EncodableVector
: IReadOnlyCollection<Asn1Encodable>
    {
        internal static readonly Asn1Encodable[] EmptyElements = Array.Empty<Asn1Encodable>();

        private const int DefaultCapacity = 10;

        /// <summary>Create a vector holding the elements of a collection.</summary>
        /// <param name="c">The c.</param>
        /// <returns>The new vector.</returns>
        public static Asn1EncodableVector FromCollection(IReadOnlyCollection<Asn1Encodable> c)
        {
            Asn1EncodableVector v = new Asn1EncodableVector(c.Count);
            v.AddAll((IEnumerable<Asn1Encodable>)c);
            return v;
        }

        /// <summary>Create a vector holding a single element.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The new vector.</returns>
        public static Asn1EncodableVector FromElement(Asn1Encodable element) => new Asn1EncodableVector(1){ element };

        /// <summary>Create a vector holding the elements of a sequence.</summary>
        /// <param name="e">The exception.</param>
        /// <returns>The new vector.</returns>
        public static Asn1EncodableVector FromEnumerable(IEnumerable<Asn1Encodable> e)
        {
            Asn1EncodableVector v = new Asn1EncodableVector();
            v.AddAll(e);
            return v;
        }

        /// <summary>Create a new <see cref="Asn1EncodableVector"/>.</summary>
        /// <param name="element">The element.</param>
        public Asn1EncodableVector(Asn1Encodable element)
            : this()
        {
            Add(element);
        }

        /// <summary>Create a new <see cref="Asn1EncodableVector"/>.</summary>
        /// <param name="element1">The element 1.</param>
        /// <param name="element2">The element 2.</param>
        public Asn1EncodableVector(Asn1Encodable element1, Asn1Encodable element2)
            : this()
        {
            Add(element1);
            Add(element2);
        }

        /// <summary>Create a new <see cref="Asn1EncodableVector"/>.</summary>
        /// <param name="v">The v.</param>
        public Asn1EncodableVector(params Asn1Encodable[] v)
            : this()
        {
            Add(v);
        }

        /// <summary>Add two elements to the vector.</summary>
        /// <param name="element1">The element 1.</param>
        /// <param name="element2">The element 2.</param>
        public void Add(Asn1Encodable element1, Asn1Encodable element2)
        {
            Add(element1);
            Add(element2);
        }

        /// <summary>Add elements to the vector.</summary>
        /// <param name="objs">The elements to add.</param>
        public void Add(params Asn1Encodable[] objs)
        {
            foreach (Asn1Encodable obj in objs)
            {
                Add(obj);
            }
        }

        /// <summary>Add each of two elements to the vector if it is not null.</summary>
        /// <param name="element1">The first element, or null.</param>
        /// <param name="element2">The second element, or null.</param>
        public void AddOptional(Asn1Encodable element1, Asn1Encodable element2)
        {
            AddOptional(element1);
            AddOptional(element2);
        }

        /// <summary>Add each of the elements to the vector if it is not null.</summary>
        /// <param name="elements">The elements, any of which may be null.</param>
        public void AddOptional(params Asn1Encodable[] elements)
        {
            if (elements != null)
            {
                foreach (var element in elements)
                {
                    AddOptional(element);
                }
            }
        }

        /// <summary>Add an element to the vector in a context-specific tagged object, if it is not null.</summary>
        /// <param name="isExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="obj">The element, or null.</param>
        // TODO[api] Rename 'isExplicit' to 'declaredExplicit', 'obj' to 'element'
        public void AddOptionalTagged(bool isExplicit, int tagNo, Asn1Encodable obj)
        {
            if (null != obj)
            {
                AddTagged(isExplicit, tagNo, obj);
            }
        }

        /// <summary>Add an element to the vector in a tagged object, if it is not null.</summary>
        /// <param name="isExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="obj">The element, or null.</param>
        // TODO[api] Rename 'isExplicit' to 'declaredExplicit', 'obj' to 'element'
        public void AddOptionalTagged(bool isExplicit, int tagClass, int tagNo, Asn1Encodable obj)
        {
            if (null != obj)
            {
                AddTagged(isExplicit, tagClass, tagNo, obj);
            }
        }

        /// <summary>Add an element to the vector in a context-specific tagged object.</summary>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="element">The element.</param>
        public void AddTagged(bool declaredExplicit, int tagNo, Asn1Encodable element)
        {
            Add(new DerTaggedObject(declaredExplicit, tagNo, element));
        }

        /// <summary>Add an element to the vector in a tagged object.</summary>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="element">The element.</param>
        public void AddTagged(bool declaredExplicit, int tagClass, int tagNo, Asn1Encodable element)
        {
            Add(new DerTaggedObject(declaredExplicit, tagClass, tagNo, element));
        }

        /// <summary>Add all the elements of a sequence to the vector.</summary>
        /// <param name="e">The elements to add.</param>
        public void AddAll(IEnumerable<Asn1Encodable> e)
        {
            if (e == null)
                throw new ArgumentNullException(nameof(e));

            foreach (Asn1Encodable obj in e)
            {
                Add(obj);
            }
        }

        /// <summary>Add all the elements of a collection to the vector.</summary>
        /// <param name="c">The elements to add.</param>
        public void AddAll(IReadOnlyCollection<Asn1Encodable> c)
        {
            if (c == null)
                throw new ArgumentNullException(nameof(c));

            int otherElementCount = c.Count;
            if (otherElementCount < 1)
                return;

            PrepareCapacity(otherElementCount);

            AddAll((IEnumerable<Asn1Encodable>)c);
        }

        /// <summary>Gets the element at the given index.</summary>
        /// <param name="index">The index.</param>
        public Asn1Encodable this[int index]
        {
            get
            {
                if (index >= elementCount)
                    throw new IndexOutOfRangeException(index + " >= " + elementCount);

                return elements[index];
            }
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator()
        {
            return GetEnumerator();
        }

        /// <summary>Return the enumerator.</summary>
        public IEnumerator<Asn1Encodable> GetEnumerator()
        {
            IEnumerable<Asn1Encodable> e = EnumerateElements(elements, elementCount);
            return e.GetEnumerator();
        }

        private int PrepareCapacity(int requiredCapacity)
        {
            int capacity = elements.Length;
            int minCapacity = elementCount + requiredCapacity;
            if ((minCapacity > capacity) | copyOnWrite)
            {
                Reallocate(minCapacity);
            }
            return minCapacity;
        }

        private static Asn1Encodable[] CopyElements(Asn1Encodable[] elements, int elementCount)
        {
            if (elementCount < 1)
                return EmptyElements;

            Asn1Encodable[] copy = new Asn1Encodable[elementCount];
            Array.Copy(elements, 0, copy, 0, elementCount);
            return copy;
        }

        private static IEnumerable<Asn1Encodable> EnumerateElements(Asn1Encodable[] elements, int elementCount)
        {
            for (int i = 0; i < elementCount; ++i)
                yield return elements[i];
        }
    }
}
