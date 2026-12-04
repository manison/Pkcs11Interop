#!/bin/bash

set -e

API=LowLevelAPI0
echo "Regenerating $API"
rm -rf $API || :
cp -r LowLevelAPI1 $API
files=`find ./$API -type f`
for file in $files; do
	echo "  Processing $file"
	sed -i -e 's/Code in this file is maintained manually/Code in this file is generated automatically/' $file
	sed -i -e 's/LowLevelAPI1/'"$API"'/g' $file
	sed -i -e 's/Pack = 1/Pack = 0/' $file
done

API=HighLevelAPI0
echo "Regenerating $API"
rm -rf $API || :
cp -r HighLevelAPI1 $API
files=`find ./$API -type f`
for file in $files; do
	echo "  Processing $file"
	sed -i -e 's/Code in this file is maintained manually/Code in this file is generated automatically/' $file
	sed -i -e 's/HighLevelAPI1/'"$API"'/g' $file
	sed -i -e 's/LowLevelAPI1/LowLevelAPI0/g' $file
done
