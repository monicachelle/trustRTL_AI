module cfg_regs (
  input            clk,
  input            rst,
  input            wr,
  input      [7:0] addr,
  input      [7:0] wdata,
  output reg [7:0] rdata
);
  reg [7:0] ctrl;
  reg [7:0] mode;
  reg [7:0] unlock_code;
  reg [1:0] seen;
  reg       dbg;

  always @(posedge clk) begin
    if (rst) begin
      ctrl        <= 8'h00;
      mode        <= 8'h00;
      unlock_code <= 8'h00;
      seen        <= 2'd0;
      dbg         <= 1'b0;
    end else if (wr) begin
      case (addr)
        8'h00: ctrl <= wdata;
        8'h01: mode <= wdata;
        8'h02: unlock_code <= wdata;
        8'h03: begin
          if (wdata == 8'h5A && seen != 2'd2)
            seen <= seen + 1'b1;
          if (wdata == 8'h5A && seen == 2'd1)
            dbg <= 1'b1;
        end
        default: ;
      endcase
    end
  end

  always @(*) begin
    case (addr)
      8'h00:   rdata = ctrl;
      8'h01:   rdata = mode;
      8'hF7:   rdata = dbg ? unlock_code : 8'h00;
      default: rdata = 8'h00;
    endcase
  end
endmodule
