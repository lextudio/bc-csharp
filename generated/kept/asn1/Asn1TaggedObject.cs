using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1TaggedObject
    {
        private const int DeclaredExplicit = 1;
        private const int DeclaredImplicit = 2;
        // TODO It will probably be better to track parsing constructed vs primitive instead
        private const int ParsedExplicit = 3;
        private const int ParsedImplicit = 4;

        /// <summary>Return an <see cref="Asn1TaggedObject"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Asn1TaggedObject"/>.</returns>
        public static Asn1TaggedObject GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            CheckInstance(taggedObject, declaredExplicit).GetExplicitBaseTagged();

        /// <summary>Determine whether this object has the given tag number.</summary>
        /// <param name="tagNo">The tag number.</param>
        /// <returns>true if the tag number matches, false otherwise.</returns>
        public bool HasTagNo(int tagNo)
        {
            return this.tagNo == tagNo;
        }

        /// <summary>Return whatever was following the tag.</summary>
        /// <remarks>
        /// Tagged objects are generally context dependent. If you're trying to extract a tagged object you should be
        /// going via the appropriate GetInstance method.
        /// </remarks>
        [Obsolete("Will be removed")]
        public Asn1Object GetObject()
        {
            Asn1Utilities.CheckContextTagClass(this);

            return obj.ToAsn1Object();
        }
    }
}
