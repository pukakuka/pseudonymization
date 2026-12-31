.PHONY: pack, clean

pack: clean
	git ls-files | zip xolesa00.zip -@ -x live_demo/xolesa00_final_15min.mp4

clean:
	rm -f xolesa00.zip
