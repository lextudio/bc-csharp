using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class Attribute
    {

        /// <summary>Return an <see cref="Attribute"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Attribute"/>.</returns>
        public static Attribute GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new Attribute(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="Attribute"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Attribute"/>.</returns>
        public static Attribute GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new Attribute(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
