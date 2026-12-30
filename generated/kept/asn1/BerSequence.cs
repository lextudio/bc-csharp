using System;
using System.Collections.Generic;

using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1
{
    partial class BerSequence
    {

        /// <summary>Create a <see cref="BerSequence"/> holding two elements.</summary>
        /// <param name="element1">The first element.</param>
        /// <param name="element2">The second element.</param>
        /// <returns>The new <see cref="BerSequence"/>.</returns>
        public static new BerSequence FromElements(Asn1Encodable element1, Asn1Encodable element2) =>
            new BerSequence(element1, element2);

        /// <summary>Create a <see cref="BerSequence"/> from an array of elements.</summary>
        /// <param name="elements">The elements.</param>
        /// <returns>The new <see cref="BerSequence"/>.</returns>
        public static new BerSequence FromElements(Asn1Encodable[] elements)
        {
            if (elements == null)
                throw new ArgumentNullException(nameof(elements));

            return elements.Length < 1 ? Empty : new BerSequence(elements);
        }
    }
}
