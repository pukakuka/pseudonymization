.PHONY: pack, clean

pack: clean
	git ls-files | zip xolesa00.zip -@

clean:
	rm -f xolesa00.zip
