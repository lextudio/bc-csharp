using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1Set
: IReadOnlyCollection<Asn1Encodable>
    {

        /// <summary>Return an <see cref="Asn1Set"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Asn1Set"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Asn1Set GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Asn1Set existing)
                return existing;

            return null;
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

        /// <summary>Return the enumerator.</summary>
        public virtual IEnumerator<Asn1Encodable> GetEnumerator()
        {
            IEnumerable<Asn1Encodable> e = elements;
            return e.GetEnumerator();
        }

        /**
         * return the object at the set position indicated by index.
         *
         * @param index the set number (starting at zero) of the object
         * @return the object at the set position indicated by index.
         */
        public virtual Asn1Encodable this[int index] => elements[index];

        /// <summary>Apply a function to each element of the set.</summary>
        /// <param name="func">The function to apply.</param>
        /// <returns>An array of the results.</returns>
        public virtual T[] MapElements<T>(Func<Asn1Encodable, T> func) => CollectionUtilities.Map(elements, func);
    }
}
