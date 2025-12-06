#agntwall +classifier. same args as agntwall
import os,sys
here=os.path.dirname(os.path.abspath(__file__));sys.path[:0]=[here,os.path.join(here,'..','common')]
import agntwall
sys.exit(agntwall.main(sys.argv))
